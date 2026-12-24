//go:build linux

package nikoserver

import (
	"cmp"
	"context"
	"math"
	"net"
	"os"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/arngory/niko-server/nikoserver/memlimit"
	squic "github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing/common"
	"golang.org/x/sys/unix"
)

// The kernel's memory under a TCP stream that stands still. A download
// whose client does not read (a paused video) waits in the backend's
// write, and its destination fills the socket's receive buffer, 0.2 to 1.2
// MiB a stream; an upload whose destination does not read fills the send
// buffer. The budget of hymem.go does not see either. They are charged to
// the unit's cgroup, which cannot reclaim them (past memory.high the
// backend stalls whole), and to the host's TCP memory: past the middle of
// net.ipv4.tcp_mem (27 MiB on a host of 512 MiB, 55 on one of 1 GiB) the
// kernel stops every TCP socket's window from growing, of all processes,
// until it falls under the least one. 150 paused downloads did that on
// 1 GiB: a new download beside them got 0.9 Mbit/s at 60 ms, 281 without
// (raycontrol docs/spec/memory-v1.md §2.1).
//
// So once a second (watch) the streams are looked at. From half of a mark
// on (marks) each socket is asked what it holds and what its destination
// took. A stream waits while at every look its socket holds stallHeld or
// more and less than stallMoved went through since it began to. At a mark
// streams are reset until what they held brings the memory under the
// mark's second value, stallRound a look at most, of the users whose
// sockets hold more than the level at which that would be reached
// (stallLevel), the one who holds the most first: those that waited for
// stallGrace, the longest first; then those of which nothing went through
// for stallSoon; then those that waited for stallSoon and trickle. A user
// under the level loses nothing, however long a stream of theirs stands
// still: no one makes the others pay for what they hold. An idle stream is
// never reset: nothing waits in its socket. The client sees a reset, not
// the end of a file cut short, and asks for the rest again.
const (
	stallEvery = time.Second
	// stallGrace: a client's window is opened by a quarter at a time
	// (quic-go), 2 MiB of Hysteria's 8, so one that reads slower than some
	// 70 KB/s looks still for longer than this between two (than stallSoon:
	// 200 KB/s).
	stallGrace = 30 * time.Second
	// stallSoon, as naive's: past the middle of tcp_mem every connection of
	// the host crawls, and a client's connection window that the reset
	// streams gave back lets the others of it move once more, 400 paused
	// downloads on 512 MiB in waves of the grace each.
	stallSoon = 10 * time.Second
	// stallHeld: what 1024 streams of a user (hylimits.go) may hold unseen,
	// 8 MiB, is well under the least mark.
	stallHeld = 8 << 10
	// stallMoved: 8.7 KB/s over stallGrace, 26 over stallSoon.
	stallMoved = 256 << 10
	stallRound = 64
	// stallShares: the least users the level's floor counts on.
	stallShares = 8
	stallWarn   = time.Minute
)

// stallMark is a memory that must stay low: evictions begin with used at
// on and go on until it is at off.
type stallMark struct{ used, on, off int64 }

// hyFlow is one TCP stream at its destination.
type hyFlow struct {
	user string
	out  syscall.RawConn
	cut  func() // resets both ends
	// down and up are the bytes through, by the copy's counters: down's to
	// the client, up's into the socket.
	down, up atomic.Int64

	// The scanner's own.
	downWait, upWait stallWait
	held             int64 // the socket's memory at this look
}

// stallWait is since when a direction's bytes wait, and the count then;
// and since when the count is the same.
type stallWait struct {
	since time.Time // zero: they do not
	from  int64
	still time.Time
	last  int64
}

// look notes a direction's state: held bytes wait in the socket, moved
// went through so far.
func (w *stallWait) look(now time.Time, held, moved int64) {
	switch {
	case held < stallHeld:
		w.since = time.Time{}
	case w.since.IsZero() || moved-w.from >= stallMoved:
		w.since, w.from = now, moved
		w.still, w.last = now, moved
	case moved != w.last:
		w.still, w.last = now, moved
	}
}

// hyStalls are a backend's TCP streams and their scanner.
type hyStalls struct {
	log   *Logger
	marks func() []stallMark // nil: no scanner (tests)

	mu    sync.Mutex
	flows map[*hyFlow]struct{}

	pressure atomic.Bool
	evicted  atomic.Int64

	// The scanner's own.
	on     []bool
	list   []*hyFlow
	warned int64
	warnAt time.Time
}

func newHyStalls(log *Logger, marks func() []stallMark) *hyStalls {
	return &hyStalls{log: log, marks: marks, flows: map[*hyFlow]struct{}{}}
}

// HyStallStats is what the evictions did, in the answer to the stats
// socket's traffic line: numbers only.
type HyStallStats struct {
	Pressure bool  `json:"pressure"` // a mark is on
	Evicted  int64 `json:"evicted"`  // streams reset since the process started
}

// stats is nil with nothing to say.
func (s *hyStalls) stats() *HyStallStats {
	st := HyStallStats{Pressure: s.pressure.Load(), Evicted: s.evicted.Load()}
	if st == (HyStallStats{}) {
		return nil
	}
	return &st
}

// add counts a user's stream between conn, the client's, and out until
// done; its down and up are for the copy to count.
func (s *hyStalls) add(user string, conn, out net.Conn) (f *hyFlow, done func()) {
	f = &hyFlow{user: user}
	sc, ok := out.(syscall.Conn)
	if !ok {
		return f, func() {}
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return f, func() {}
	}
	f.out = raw
	f.cut = func() {
		// The stream first: the copy, once out fails it, would end the
		// stream clean.
		if st, ok := common.Cast[interface {
			CancelWrite(code squic.StreamErrorCode)
			CancelRead(code squic.StreamErrorCode)
		}](conn); ok {
			st.CancelWrite(squic.StreamErrorCode(http3.ErrCodeInternalError))
			st.CancelRead(squic.StreamErrorCode(http3.ErrCodeInternalError))
		}
		if t, ok := out.(interface{ SetLinger(sec int) error }); ok {
			_ = t.SetLinger(0) // what waits to be sent goes too
		}
		_ = out.Close()
	}
	s.mu.Lock()
	s.flows[f] = struct{}{}
	s.mu.Unlock()
	return f, func() {
		s.mu.Lock()
		delete(s.flows, f)
		s.mu.Unlock()
	}
}

// watch looks every stallEvery until ctx ends.
func (s *hyStalls) watch(ctx context.Context) {
	if s.marks == nil {
		return
	}
	tick := time.NewTicker(stallEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.look(now, s.marks())
		}
	}
}

// look is one look at the memory and, from half of a mark on, at the
// streams.
func (s *hyStalls) look(now time.Time, marks []stallMark) {
	if len(s.on) != len(marks) {
		s.on = make([]bool, len(marks))
	}
	var near, pressure bool
	var want, off int64
	for i, m := range marks {
		if m.on <= 0 {
			s.on[i] = false
			continue
		}
		near = near || m.used >= m.on/2
		s.on[i] = m.used >= m.on || s.on[i] && m.used > m.off
		if s.on[i] {
			pressure = true
			if w := m.used - m.off; w > want {
				want, off = w, m.off
			}
		}
	}
	s.pressure.Store(pressure)
	near = near || pressure
	s.mu.Lock()
	s.list = s.list[:0]
	for f := range s.flows {
		if near {
			s.list = append(s.list, f)
		} else {
			f.downWait, f.upWait = stallWait{}, stallWait{}
		}
	}
	s.mu.Unlock()
	for _, f := range s.list {
		m := sockWaits(f.out)
		f.held = m.all
		f.downWait.look(now, m.in, f.down.Load())
		// What the destination took, not what the socket did: the kernel
		// drains up to 4 MiB to a slow one while the copy waits, or after
		// the client's end.
		f.upWait.look(now, m.out, f.up.Load()-m.unacked)
	}
	if pressure {
		for _, f := range pickStalled(s.list, now, want, off) {
			f.cut()
			s.evicted.Add(1)
		}
	}
	clear(s.list) // no hold on the streams that end
	s.warn(now)
}

// The passes of pickStalled over the streams, in their order.
const (
	passStalled = iota // waits for stallGrace
	passStill          // nothing went through for stallSoon
	passTrickle        // waits for stallSoon
	passes
)

// stalled is since when the stream is what the pass takes, and whether it
// is.
func (f *hyFlow) stalled(now time.Time, pass int) (since time.Time, ok bool) {
	for _, w := range []stallWait{f.downWait, f.upWait} {
		at, grace := w.since, stallSoon
		switch pass {
		case passStalled:
			grace = stallGrace
		case passStill:
			at = w.still
		}
		if !w.since.IsZero() && now.Sub(at) >= grace && (!ok || at.Before(since)) {
			since, ok = at, true
		}
	}
	return since, ok
}

// stallLevel is how much each user's sockets may hold for all of them to
// hold want less: who holds more gives down to it. It is never under a
// user's share of half of off, the mark's second value, over stallShares
// users at least: with all of them under that the streams hold less than
// half of off, another process the rest, and resetting them would be in
// vain.
func stallLevel(held map[string]int64, want, off int64) int64 {
	floor := off / 2 / int64(max(len(held), stallShares))
	sizes := make([]int64, 0, len(held))
	var left int64
	for _, n := range held {
		sizes = append(sizes, n)
		left += n
	}
	if left -= want; left <= 0 {
		return floor
	}
	slices.Sort(sizes)
	for i, n := range sizes {
		share := left / int64(len(sizes)-i)
		if n > share {
			return max(share, floor)
		}
		left -= n
	}
	return math.MaxInt64 // want is 0
}

// pickStalled are the streams to reset to free want bytes and come to off:
// each time the longest stalled, by the pass, of the user whose sockets,
// the moving ones too, hold the most then, while over the level.
func pickStalled(flows []*hyFlow, now time.Time, want, off int64) []*hyFlow {
	held := map[string]int64{}
	for _, f := range flows {
		held[f.user] += f.held
	}
	level := stallLevel(held, want, off)
	var out []*hyFlow
	picked := map[*hyFlow]bool{}
	for pass := range passes {
		type stalled struct {
			f     *hyFlow
			since time.Time
		}
		byUser := map[string][]stalled{}
		for _, f := range flows {
			if held[f.user] <= level || picked[f] {
				continue
			}
			if since, ok := f.stalled(now, pass); ok {
				byUser[f.user] = append(byUser[f.user], stalled{f, since})
			}
		}
		for _, l := range byUser {
			slices.SortFunc(l, func(a, b stalled) int {
				return cmp.Or(a.since.Compare(b.since), cmp.Compare(b.f.held, a.f.held))
			})
		}
		for want > 0 && len(out) < stallRound && len(byUser) > 0 {
			var most string
			first := true
			for user := range byUser {
				if first || held[user] > held[most] {
					most, first = user, false
				}
			}
			f := byUser[most][0].f
			out, picked[f] = append(out, f), true
			want -= f.held
			held[most] -= f.held
			if byUser[most] = byUser[most][1:]; len(byUser[most]) == 0 || held[most] <= level {
				delete(byUser, most)
			}
		}
	}
	return out
}

// warn says, once in stallWarn at most, how many streams were reset since
// it last did: a number, nobody and nowhere.
func (s *hyStalls) warn(now time.Time) {
	n := s.evicted.Load()
	if n == s.warned || !s.warnAt.IsZero() && now.Sub(s.warnAt) < stallWarn {
		return
	}
	if s.log != nil {
		s.log.Warnf("memory: %d TCP streams nobody read reset to free socket memory", n-s.warned)
	}
	s.warned, s.warnAt = n, now
}

// sockMem is what the kernel holds for a TCP socket: received and unread,
// queued to send, and all of it with what it allocated ahead; and the
// bytes, not their memory, that the peer has not acknowledged.
type sockMem struct{ in, out, all, unacked int64 }

// destLinger is how long a destination may take none of what it was sent
// before its stream ended.
const destLinger = 30 * time.Second

// destConn is a stream's destination. Closed, the kernel goes on sending
// what is queued to it, up to 4 MiB; one that takes none of it for
// linger loses it: it would hold the host's TCP memory for minutes
// with no stream left to reset for it.
type destConn struct {
	*net.TCPConn
	linger time.Duration
}

func (c destConn) Close() error {
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(c.linger/time.Millisecond))
		})
	}
	return c.TCPConn.Close()
}

// lingerDest is out, with the bound on what its close leaves queued.
func lingerDest(out net.Conn, linger time.Duration) net.Conn {
	if t, ok := out.(*net.TCPConn); ok {
		return destConn{t, linger}
	}
	return out
}

// sockWaits reads a socket's (SO_MEMINFO, SIOCOUTQ). Zeros for one closed.
func sockWaits(c syscall.RawConn) (s sockMem) {
	var m [unix.SK_MEMINFO_VARS]uint32
	n := uint32(unsafe.Sizeof(m))
	var errno syscall.Errno
	var unacked int
	// x/sys has no getsockopt of SO_MEMINFO's array.
	if err := c.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_MEMINFO,
			uintptr(unsafe.Pointer(&m[0])), uintptr(unsafe.Pointer(&n)), 0)
		if m[unix.SK_MEMINFO_WMEM_QUEUED] > 0 {
			unacked, _ = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ)
		}
	}); err != nil || errno != 0 {
		return sockMem{}
	}
	s.in = int64(m[unix.SK_MEMINFO_RMEM_ALLOC]) + int64(m[unix.SK_MEMINFO_BACKLOG])
	s.out = int64(m[unix.SK_MEMINFO_WMEM_QUEUED])
	s.all = s.in + s.out + int64(m[unix.SK_MEMINFO_FWD_ALLOC])
	s.unacked = int64(unacked)
	return s
}

// Where the host's TCP memory is read: its use and the kernel's bounds,
// both in pages, IPv6's in them too. A network namespace of its own has no
// tcp_mem: no mark then.
const (
	sockstatFile = "/proc/net/sockstat"
	tcpMemFile   = "/proc/sys/net/ipv4/tcp_mem"
)

// stallMarks are the marks of a process of memory l: the host's TCP
// memory, and in a cgroup (v2) with a limit the unit's (unitMarks).
func stallMarks(l memlimit.Limits) func() []stallMark {
	stat := memlimit.StatFile(memlimit.System)
	throttle := l.Base()
	samples := []metrics.Sample{{Name: "/gc/heap/live:bytes"}, {Name: "/gc/heap/goal:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"}, {Name: "/gc/gomemlimit:bytes"}}
	return func() []stallMark {
		tcp := tcpMark(sockstatFile, tcpMemFile, int64(os.Getpagesize()))
		if throttle <= 0 || stat == "" {
			return []stallMark{tcp, {}, {}}
		}
		sock, err := memlimit.Sock(stat)
		if err != nil {
			return []stallMark{tcp, {}, {}}
		}
		metrics.Read(samples)
		v := func(i int) int64 {
			if samples[i].Value.Kind() != metrics.KindUint64 {
				return 0
			}
			return int64(min(samples[i].Value.Uint64(), math.MaxInt64/4))
		}
		return append([]stallMark{tcp}, unitMarks(v(0), v(1), v(2), v(3), sock, throttle)...)
	}
}

// unitMarks are the two marks raycontrol's naive starts at (memory-v1 §5):
// the live heap, the stacks and the sockets at 85 % of the Go memory
// limit, and the heap's goal, within the limit, with both at 95 % of
// where the kernel throttles the unit. Off 5 % lower and not at naive's
// second marks: a heap that fills the most of it would never let the
// sockets reach those, and every stalled stream would go.
func unitMarks(live, goal, stacks, limit, sock, throttle int64) []stallMark {
	return []stallMark{
		{live + stacks + sock, limit / 100 * 85, limit / 100 * 80},
		{min(goal, limit) + stacks + sock, throttle / 100 * 95, throttle / 100 * 90},
	}
}

// tcpMark is the mark of the host's TCP memory: on at 9/10 of tcp_mem's
// middle, before the kernel's own pressure, off at the least of the
// three, where the kernel's ends, or 3/4 of the middle.
func tcpMark(sockstat, tcpMem string, page int64) stallMark {
	b, err := os.ReadFile(tcpMem)
	if err != nil {
		return stallMark{}
	}
	f := strings.Fields(string(b))
	if len(f) != 3 {
		return stallMark{}
	}
	low, err1 := strconv.ParseInt(f[0], 10, 64)
	mid, err2 := strconv.ParseInt(f[1], 10, 64)
	if err1 != nil || err2 != nil || low <= 0 || mid <= 0 || mid > math.MaxInt64/page/10 {
		return stallMark{}
	}
	b, err = os.ReadFile(sockstat)
	if err != nil {
		return stallMark{}
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		rest, ok := strings.CutPrefix(line, "TCP: ")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		for i := 0; i+1 < len(f); i += 2 {
			if f[i] == "mem" {
				used, err := strconv.ParseInt(f[i+1], 10, 64)
				if err != nil || used < 0 || used > math.MaxInt64/page {
					return stallMark{}
				}
				return stallMark{used * page, mid * page / 10 * 9, min(low, mid/4*3) * page}
			}
		}
	}
	return stallMark{}
}
