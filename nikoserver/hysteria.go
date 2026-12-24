//go:build linux

package nikoserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	squic "github.com/sagernet/quic-go"
	sbtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/hysteria"
	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Hysteria2 backends (SPEC §3.2): hy2-masq (the site's certificate, an empty
// 404 for anyone without a password) and hy2-obfs (salamander, a pinned
// self-signed certificate). The front passes their datagrams in mode
// packet; streams and datagrams of users go out to public addresses only.

// UsersFile is the users file of CONFIG.md; a backend reads its own kind.
type UsersFile struct {
	Users []struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
		Hy2     *struct {
			Password string `json:"password"`
		} `json:"hy2,omitempty"`
		Yggdrasil *struct {
			PublicKey string `json:"public_key"`
			// LAN (v0.16.0): the key's group, its user's base name
			// (raycontrol lan-v1 §2.2); absent or "" none.
			LAN string `json:"lan,omitempty"`
		} `json:"yggdrasil,omitempty"`
	} `json:"users"`
}

// readHy2Users returns the names and passwords of the enabled Hysteria2
// users; the service knows each session's user by its name.
func readHy2Users(path string) ([]string, []string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var f UsersFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, nil, err
	}
	var names, passwords []string
	for _, u := range f.Users {
		if u.Enabled && u.Hy2 != nil && u.Hy2.Password != "" {
			names = append(names, u.Name)
			passwords = append(passwords, u.Hy2.Password)
		}
	}
	return names, passwords, nil
}

// runHysteria serves a Hysteria2 backend on the front's datagrams.
// hysteriaIdle is the Hysteria2 listener's QUIC idle timeout.
const hysteriaIdle = 60 * time.Second

// hysteriaKeepAlive is the server's own keepalive (client #148): longer
// than a client's 25 s plus a round trip, shorter than a NAT's 30 s.
const hysteriaKeepAlive = 28 * time.Second

// hysteriaQUICOptions is the Hysteria2 server's QUIC: its idle timeout,
// keepalive and streams, and with salamander a first packet 8 bytes
// smaller.
//
// 60 s idle rather than Hysteria's 30: a side pings at min(its own
// keepalive, idle/2) after the last packet it got, so a client asking for
// 25 s (Niko 1.28) can keep 25 s and not 15.
//
// The server's keepalive is 28 s, not sing-quic's 10 s. A 10 s PING,
// answered at once, reset a client's 25 s timer before it ran out: a phone
// at rest woke every 10 s, 360 times an hour, on the server's account. Now
// a client that keeps alive every 25 s (Niko) or more often (Hysteria's
// own 10 s) resets the server's timer first, its round trip and ACK delay
// under 3 s, and the server never pings it. A client that falls silent
// gets a PING every 28 s, and its answer keeps the connection and its NAT
// binding: a phone asleep, whose Go timers stop with the CPU
// (CLOCK_MONOTONIC does not count suspend; Niko holds no alarm or wakelock
// for them), would otherwise lose the connection after 60 s, and under
// salamander, with no stateless resets, its next requests would wait out a
// whole idle timeout. 28 s and not idle/2: the PING leaves 28 s after the
// phone's last ACK came and must reach the phone before a NAT binding of
// 30 s (some mobile networks; RFC 4787 asks for 2 min) refreshed by that ACK
// ends, which holds for a round trip under 2 s.
//
// The front sends with DF set (probeMTU): salamander's 8 bytes of salt
// come on top of quic-go's first packets of 1280, so they start 8 bytes
// smaller and leave the front at 1280 like every other QUIC on it. Path
// MTU discovery then counts only what came through, the salt included.
func hysteriaQUICOptions(salamander bool) qtls.QUICOptions {
	o := qtls.QUICOptions{IdleTimeout: hysteriaIdle, KeepAlivePeriod: hysteriaKeepAlive, MaxConcurrentStreams: hy2MaxStreams}
	if salamander {
		o.InitialPacketSize = 1280 - 8
	}
	return o
}

// hy2MaxStreams is how many streams (TCP requests) one QUIC connection may
// have open at once (raycontrol conn-limit-v1 §3.2); sing-quic's own is
// 2^60. A client opens a stream without waiting, and one past the
// connection's limit fails the whole connection ("too many open streams"):
// so this is above a user's limit of TCP at once (1024), which answers
// first, with its reason. With the limits off, it alone bounds a connection.
const hy2MaxStreams = 2048

// hy2PendingStreams is how many streams of a connection are read at once
// before they are known (the service's PendingStreams, v0.19.3): until
// their frame type, and an HTTP request until it is answered, each within
// hy2RequestWait. A client opens a stream with its first bytes, so these
// pass at once; one that sent a byte of a frame type and stopped held a
// goroutine until the connection ended, up to hy2MaxStreams a connection,
// before or after a password. The rest wait in quic-go's queue, as
// raycontrol's naive-quic has them wait (naive.PendingStreams).
const hy2PendingStreams = 64

func runHysteria(ctx context.Context, c *BackendConfig, conn *packetConn, log *Logger, dial dialFunc) error {
	return runHysteriaWith(ctx, c, conn, log, dial, newHyLimits())
}

// hysteriaTLS is a backend's TLS. hy2-obfs takes X25519MLKEM768 only, as
// before. hy2-masq takes the groups the site on its address takes, Go's
// defaults (X25519MLKEM768 first; TLS 1.3, QUIC has no other), and a
// password only on a connection whose key exchange was X25519MLKEM768
// (AuthCurve): any other gets the masquerade, as a wrong password does.
// Before v0.19.3 hy2-masq refused other groups in the handshake, and a
// probe without ML-KEM told it, and raycontrol's naive-quic and DoH3 on the
// same address, from the site under the same certificate (protocol review
// 2026-11-21, M3). Behind salamander no one without its key sees a
// handshake: hy2-obfs keeps the strict one.
func hysteriaTLS(c *BackendConfig) (option.InboundTLSOptions, tls.CurveID) {
	o := option.InboundTLSOptions{
		Enabled:         true,
		ALPN:            []string{"h3"},
		MinVersion:      "1.3",
		CertificatePath: c.TLS.CertificateFile,
		KeyPath:         c.TLS.KeyFile,
	}
	if c.Kind == "hy2-obfs" {
		o.CurvePreferences = []option.CurvePreference{option.CurvePreference(tls.X25519MLKEM768)}
		return o, 0
	}
	return o, tls.X25519MLKEM768
}

// runHysteriaWith is runHysteria with the backend's limits given (tests:
// their numbers and clock).
func runHysteriaWith(ctx context.Context, c *BackendConfig, conn *packetConn, log *Logger, dial dialFunc, lim *hyLimits) error {
	return runHysteriaMem(ctx, c, conn, log, dial, lim, newHyMemFor(procMemory(), log))
}

// runHysteriaMem is runHysteriaWith with the budget of the connections'
// windows given (tests: a small one).
func runHysteriaMem(ctx context.Context, c *BackendConfig, conn *packetConn, log *Logger, dial dialFunc, lim *hyLimits, mem *hyMem) error {
	tlsOptions, authCurve := hysteriaTLS(c)
	tlsConfig, err := sbtls.NewServer(ctx, nopLogger(), tlsOptions)
	if err != nil {
		return envError("tls: %v", err)
	}
	if err := tlsConfig.Start(); err != nil {
		return envError("tls: %v", err)
	}
	defer tlsConfig.Close()
	// With salamander_front the front takes salamander off and puts it
	// on, with each device's key: the server gets plain QUIC, and below,
	// with no password, its connection IDs and resets are plain QUIC's
	// behind the front (aheadFilter), its packets salamander's size.
	var salamander string
	if c.Kind == "hy2-obfs" && !c.Options.SalamanderFront {
		b, err := os.ReadFile(c.Options.ObfsPasswordFile)
		if err != nil {
			return envError("salamander password: %v", err)
		}
		salamander = strings.TrimRight(string(b), "\r\n")
	}
	// The switch of the per-user limits (conn_limit, conn_limit_file):
	// read now, and again at each look of the users file's watch.
	var connLimitProblem string // the file's last problem logged: once each
	connLimit := func() {
		on, problem := c.Options.connLimitOn()
		switch {
		case problem == nil:
			connLimitProblem = ""
		case problem.Error() != connLimitProblem:
			connLimitProblem = problem.Error()
			log.Warnf("conn_limit_file: %v; the limits stay on", problem)
		}
		if on == lim.off.Load() {
			lim.SetConnLimit(on)
			if on {
				log.Infof("per-user connection limits on")
			} else {
				log.Infof("per-user connection limits off")
			}
		}
	}
	connLimit()
	var live sessions
	users := newHy2Users()
	users.limits, users.mem = lim, mem
	if c.StatsSocket != "" {
		stop, err := live.serveStats(c.StatsSocket, users, log)
		if err != nil {
			return envError("stats socket: %v", err)
		}
		defer stop()
	}
	// The front sends with DF set (probeMTU): salamander's 8 bytes of salt
	// come on top of quic-go's first packets of 1280, so they start 8 bytes
	// smaller and leave the front at 1280 like every other QUIC on it. Path
	// MTU discovery then counts only what came through, the salt included.
	quicOptions := hysteriaQUICOptions(salamander != "" || c.Options.SalamanderFront)
	hysteriaWindows(&quicOptions, mem)
	// Connection IDs with the backend's label, if it has one. With them
	// the server sends stateless resets under a key from the label's, the
	// same in the next process, under salamander too: a client whose
	// connection the server dropped (it slept past the idle timeout, the
	// backend restarted) gets a reset at its next packet and reconnects at
	// once, where it waited out its own idle timeout, 60 s for Niko, with
	// no internet meanwhile. The front passes the backend only packets
	// with its label, so a prober's packets still get nothing. A packet
	// for an ID of its own it has not issued yet gets no reset
	// (aheadFilter, under salamander below it).
	var connIDs squic.ConnectionIDGenerator
	var resetKey *squic.StatelessResetKey
	var obfsFilter func(net.PacketConn) net.PacketConn
	var serveConn net.PacketConn = conn
	if gen := hysteriaCIDs(c.Options, log); gen != nil {
		connIDs = sagernetCIDs{gen}
		if k, err := hysteriaResetKey(c.Options); err == nil {
			resetKey = k
		}
		if salamander == "" {
			serveConn = aheadFilter{conn, gen}
		} else if resetKey != nil {
			obfsFilter = func(pc net.PacketConn) net.PacketConn { return aheadObfsFilter{pc, gen} }
		}
	}
	service, err := hysteria2.NewService[*hy2User](hysteria2.ServiceOptions{
		QUICOptions:           quicOptions,
		ConnectionIDGenerator: connIDs,
		// A client's new address gets the send stream only once it answered
		// a PATH_CHALLENGE there: without that one packet of a user's own
		// connection from a spoofed source aimed its download at anyone
		// (the front pins a new address by the label, or by an Initial).
		PathValidation:    true,
		StatelessResetKey: resetKey,
		ObfsConnFilter:    obfsFilter,
		ConnectionHook:    connectionHook(users, &live),
		AuthCurve:         authCurve,
		// The flight of an authenticated connection within the budget
		// (hymem.go), and a user's streams waiting for their request
		// within its limit (hylimits.go), each such wait at most
		// hy2RequestWait: a Hysteria2 client sends the request with the
		// stream's first bytes.
		WrapCongestionControl: mem.wrapSender,
		StreamStart:           lim.streamStart,
		RequestWait:           lim.n.requestWait,
		PendingStreams:        hy2PendingStreams,
		Context:               ctx,
		Logger:                hysteriaServiceLogger(),
		SendBPS:               uint64(c.Options.UpMbps * hysteria.MbpsToBps),
		ReceiveBPS:            uint64(c.Options.DownMbps * hysteria.MbpsToBps),
		SalamanderPassword:    salamander,
		TLSConfig:             tlsConfig,
		UDPTimeout:            udpIdle,
		Handler:               &outbound{dial: dial, log: log, probe: c.Options.Probe, lim: lim, stalls: mem.stalls},
		MasqueradeHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusNotFound)
		}),
	})
	if err != nil {
		return err
	}
	reload := func() error {
		names, passwords, err := readHy2Users(c.UsersFile)
		if err != nil {
			return err
		}
		// The vendored sing-quic swaps the table atomically; the connections
		// of a name gone or of a password changed close, as Yggdrasil's.
		if closed := users.set(names, passwords, service.UpdateUsers); closed > 0 {
			log.Infof("%d users, %d connections of removed users closed", len(names), closed)
		} else {
			log.Infof("%d users", len(names))
		}
		return nil
	}
	if err := reload(); err != nil {
		return envError("users: %v", err)
	}
	go watchUsers(ctx, c.UsersFile, lim.n.lookEvery, reload, func() { users.check(); connLimit() }, log)
	if err := service.Start(serveConn); err != nil {
		return err
	}
	go mem.stalls.watch(ctx)
	<-ctx.Done()
	return service.Close()
}

// hysteriaCIDs is the generator of the server's connection IDs: with the
// key of the backend's label, IDs the front routes a client by when its
// address changes (quic-cid-route-v1); nil, quic-go's random ones of 4
// bytes, without them or when the key does not read. The server sends to a
// client's new address once the client answered there (PathValidation).
func hysteriaCIDs(o BackendOptions, log *Logger) *cidGenerator {
	if o.CIDKeyFile == "" {
		return nil
	}
	codec, err := readCIDLabelKey(o.CIDKeyFile)
	if err != nil {
		log.Warnf("cid_key_file %s: %v; connection IDs without a label", o.CIDKeyFile, err)
		return nil
	}
	g, err := newCIDGenerator(codec, uint16(o.CIDLabel))
	if err != nil {
		log.Warnf("cid_label %d: %v; connection IDs without a label", o.CIDLabel, err)
		return nil
	}
	log.Infof("connection IDs with label %d (quic-cid-route-v1)", o.CIDLabel)
	return g
}

// hysteriaResetKey is the key of the server's stateless resets: from the
// key of the backend's label, so that a process after this one makes the
// same tokens for this one's IDs (quic-go's token of an ID is
// HMAC-SHA256(key, ID)); a process of its own key would send resets its
// clients drop. The label's key is the backend's, not the node's secret.
func hysteriaResetKey(o BackendOptions) (*squic.StatelessResetKey, error) {
	key, err := readHexKey(o.CIDKeyFile, 16)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("niko-server hysteria2 stateless reset v1"))
	var k squic.StatelessResetKey
	copy(k[:], m.Sum(nil))
	return &k, nil
}

// aheadObfsFilter is aheadFilter under an obfuscation, where the packets
// are plain QUIC; it drops a short header with any ID but one of the
// server's own it issued (cidGenerator.dropUnlabelled): the port stays
// silent to probes whatever the front passes.
type aheadObfsFilter struct {
	net.PacketConn
	gen *cidGenerator
}

func (f aheadObfsFilter) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := f.PacketConn.ReadFrom(b)
		if err != nil || !f.gen.dropUnlabelled(b[:n]) {
			return n, addr, err
		}
	}
}

// aheadFilter drops a client's short-header packet for an ID of the
// generator's own that it has not issued yet (cidGenerator.ahead): quic-go
// would answer it with a stateless reset, whose token then ends that
// connection when the ID is in use. The packet socket's other methods are
// its own.
type aheadFilter struct {
	*packetConn
	gen *cidGenerator
}

func (f aheadFilter) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := f.packetConn.ReadFrom(b)
		if err != nil || !f.gen.dropAhead(b[:n]) {
			return n, addr, err
		}
	}
}

// sagernetCIDs gives a generator's IDs to sagernet's quic-go.
type sagernetCIDs struct{ *cidGenerator }

func (g sagernetCIDs) GenerateConnectionID() (squic.ConnectionID, error) {
	id := g.generate()
	return squic.ConnectionIDFromBytes(id[:]), nil
}

func (sagernetCIDs) ConnectionIDLen() int { return cidLen }

// usersLookEvery is how often watchUsers looks (tests: hyLimitNumbers'
// lookEvery for Hysteria2's).
const usersLookEvery = 5 * time.Second

// watchUsers reloads the users file on SIGHUP and when it changes; check
// runs at each look, each period every (usersLookEvery) and on SIGHUP,
// whether it changed or not.
func watchUsers(ctx context.Context, path string, every time.Duration, reload func() error, check func(), log *Logger) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	var last time.Time
	if st, err := os.Stat(path); err == nil {
		last = st.ModTime()
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			check()
		case <-tick.C:
			check()
			st, err := os.Stat(path)
			if err != nil || st.ModTime().Equal(last) {
				continue
			}
			last = st.ModTime()
		}
		if err := reload(); err != nil {
			log.Warnf("users: %v", err)
		}
	}
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// outbound takes the users' streams and datagrams out to public addresses,
// within each user's limits.
type outbound struct {
	// dial reaches one address (no names: those go through the limits'
	// cache), and refuses one that is not public.
	dial  dialFunc
	log   *Logger
	probe *ProbeRoute
	// lim are the backend's limits; made at first use when nil (tests).
	lim     *hyLimits
	limOnce sync.Once
	// idle is a UDP session's udpIdle; 0 is udpIdle (tests shorten it).
	idle time.Duration
	// stalls are the backend's TCP streams, reset when they stand still
	// and the sockets' memory runs short (hystall.go); nil: not (tests).
	stalls *hyStalls
}

func (o *outbound) limits() *hyLimits {
	o.limOnce.Do(func() {
		if o.lim == nil {
			o.lim = newHyLimits()
		}
	})
	return o.lim
}

// streamContext is ctx until the stream's own end as well: a QUIC stream's
// context ends when its client gives the stream up or the connection goes.
func streamContext(ctx context.Context, conn net.Conn) (context.Context, func()) {
	s, ok := common.Cast[interface{ Context() context.Context }](conn)
	if !ok {
		return ctx, func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.Context(), cancel)
	return ctx, func() { stop(); cancel() }
}

// isProbe reports whether a destination is the probe name.
func (o *outbound) isProbe(d M.Socksaddr) bool {
	return o.probe != nil && d.IsFqdn() && strings.EqualFold(strings.TrimSuffix(d.Fqdn, "."), o.probe.Name)
}

func (o *outbound) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	user, t := userFrom(ctx)
	defer t.open()()
	// The user's limits, before the dial (raycontrol conn-limit-v1 §3.2): a
	// place among the user's streams, kept until the stream ends; a token
	// for the attempt, waited for half a second at most and no longer than
	// the stream lasts; and no debt of failed dials. A refusal goes the
	// way a dial's failure does, and says "too many connections".
	wctx, stop := streamContext(ctx, conn)
	done, kind := o.limits().tcpStart(wctx, user)
	stop()
	if kind != "" {
		o.log.Debugf("too many connections")
		_ = N.CloseOnHandshakeFailure(conn, onClose, errTooMany)
		return
	}
	defer done()
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	out, err := o.dialUser(dctx, user, destination)
	cancel()
	if err != nil {
		// The client hears why (Hysteria2's TCP response), not a bare EOF;
		// the log hears neither where nor why: no destination in it.
		reason := dialReason(err)
		if reason == errTooMany.Error() {
			o.log.Debugf("too many connections")
		} else {
			o.log.Debugf("destination unreachable")
		}
		_ = N.CloseOnHandshakeFailure(conn, onClose, errors.New(reason))
		return
	}
	out = lingerDest(out, destLinger)
	// The answer goes now, not with the destination's first bytes: a
	// client may wait for it before it sends (an honest connect), and with
	// a destination that speaks second both would wait for ever.
	if err := N.ReportConnHandshakeSuccess(conn, out); err != nil {
		out.Close()
		conn.Close()
		if onClose != nil {
			onClose(err)
		}
		return
	}
	// The user's bytes at the destination's side: read from it down,
	// written to it up. The copy unwraps the counters (the half-close and
	// the copy's fast paths stay) and adds each buffer once it is through.
	down, up := []*atomic.Int64{&t.down}, []*atomic.Int64{&t.up}
	if o.stalls != nil {
		flow, done := o.stalls.add(user, conn, out)
		defer done()
		down, up = append(down, &flow.down), append(up, &flow.up)
	}
	out = bufio.NewInt64CounterConn(out, down, up)
	err = bufio.CopyConn(ctx, conn, out)
	if onClose != nil {
		onClose(err)
	}
}

// dialReason is what a client is told of a failed dial: the kind of
// failure, not the node's own details (its resolver, its addresses).
func dialReason(err error) string {
	var dns *net.DNSError
	switch {
	case errors.Is(err, errTooMany), errors.Is(err, errLookups):
		// A lookup or one more attempt past the user's limits (Niko
		// compares the text: it must not change).
		return errTooMany.Error()
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "no route to host"
	case errors.As(err, &dns) && dns.IsNotFound:
		return "no such host"
	case errors.As(err, &dns):
		return "lookup failed"
	case errors.Is(err, errNotPublic):
		return "destination not allowed"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "timeout"
	default:
		return "unreachable"
	}
}

var errNotPublic = errors.New("destination not public")

// PublicDialer reaches public unicast addresses only: not the node, not
// loopback, private, link-local, CGNAT or multicast ranges.
func PublicDialer() *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if !Public(ap.Addr()) {
			return errNotPublic
		}
		return nil
	}}
}

var (
	cgnat     = netip.MustParsePrefix("100.64.0.0/10")
	localOnce sync.Once
	localSet  map[netip.Addr]bool
)

// Public reports a public unicast address that is not one of the node's own.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || cgnat.Contains(a) {
		return false
	}
	localOnce.Do(func() {
		localSet = map[netip.Addr]bool{}
		addrs, _ := net.InterfaceAddrs()
		for _, x := range addrs {
			if p, err := netip.ParsePrefix(x.String()); err == nil {
				localSet[p.Addr().Unmap()] = true
			}
		}
	})
	return !localSet[a]
}

func nopLogger() log.ContextLogger { return log.NewNOPFactory().NewLogger("") }

// serviceLogger is the sing-quic service's logger when set: nil but in
// the tests, which slow the service down where it logs.
var serviceLogger atomic.Pointer[log.ContextLogger]

func hysteriaServiceLogger() log.ContextLogger {
	if l := serviceLogger.Load(); l != nil {
		return *l
	}
	return nopLogger()
}
