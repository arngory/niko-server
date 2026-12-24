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
// on (marks) each socket is asked what it holds; a stream is stalled when
// at every look for stallGrace it held stallHeld or more and less than
// stallMoved went through since it began to. At the mark the stalled are
// reset, until what they held brings the memory under the mark's second
// value: of the user whose sockets hold the most first, that user's longest
// stalled first, stallRound a look at most; and when those are not enough,
// the ones of which nothing went through for stallSoon. An idle stream is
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
	stallHeld = 32 << 10
	// stallMoved: less in stallGrace is no reader but one that keeps the
	// memory (8.7 KB/s).
	stallMoved = 256 << 10
	stallRound = 64
	stallWarn  = time.Minute
)

// stallMark is a memory that must stay low: evictions begin with used at
// on and go on until it is at off.
type stallMark struct{ used, on, off int64 }

// hyFlow is one TCP stream at its destination.
type hyFlow struct {
	user string
	out  syscall.RawConn
	cut  func() // resets both ends
	// down and up are the bytes through, by the copy's counters.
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
		if t, ok := out.(*net.TCPConn); ok {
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
	var want int64
	for i, m := range marks {
		if m.on <= 0 {
			s.on[i] = false
			continue
		}
		near = near || m.used >= m.on/2
		s.on[i] = m.used >= m.on || s.on[i] && m.used > m.off
		if s.on[i] {
			pressure = true
			want = max(want, m.used-m.off)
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
		down, up, all := sockWaits(f.out)
		f.held = all
		f.downWait.look(now, down, f.down.Load())
		f.upWait.look(now, up, f.up.Load())
	}
	if pressure {
		for _, f := range pickStalled(s.list, now, want) {
			f.cut()
			s.evicted.Add(1)
		}
	}
	clear(s.list) // no hold on the streams that end
	s.warn(now)
}

// stalled is since when the stream is, for stallGrace or longer; with soon,
// since when nothing went through, for stallSoon or longer.
func (f *hyFlow) stalled(now time.Time, soon bool) (since time.Time, ok bool) {
	for _, w := range []stallWait{f.downWait, f.upWait} {
		at, grace := w.since, stallGrace
		if soon {
			at, grace = w.still, stallSoon
		}
		if !w.since.IsZero() && now.Sub(at) >= grace && (!ok || at.Before(since)) {
			since, ok = at, true
		}
	}
	return since, ok
}

// pickStalled are the streams to reset to free want bytes: each time the
// longest stalled of the user whose sockets, the moving ones too, hold the
// most then; those stalled for stallGrace, and then those still for
// stallSoon.
func pickStalled(flows []*hyFlow, now time.Time, want int64) []*hyFlow {
	held := map[string]int64{}
	for _, f := range flows {
		held[f.user] += f.held
	}
	var out []*hyFlow
	picked := map[*hyFlow]bool{}
	for _, soon := range []bool{false, true} {
		type stalled struct {
			f     *hyFlow
			since time.Time
		}
		byUser := map[string][]stalled{}
		for _, f := range flows {
			if since, ok := f.stalled(now, soon); ok && !picked[f] {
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
			if byUser[most] = byUser[most][1:]; len(byUser[most]) == 0 {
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
		s.log.Warnf("memory: %d TCP streams that stood still reset to free socket memory", n-s.warned)
	}
	s.warned, s.warnAt = n, now
}

// sockWaits is what the kernel holds for a TCP socket (SO_MEMINFO):
// received and unread, queued to send, and all of it with what it
// allocated ahead. Zeros for one closed.
func sockWaits(c syscall.RawConn) (in, out, all int64) {
	var m [unix.SK_MEMINFO_VARS]uint32
	n := uint32(unsafe.Sizeof(m))
	var errno syscall.Errno
	// x/sys has no getsockopt of SO_MEMINFO's array.
	if err := c.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_MEMINFO,
			uintptr(unsafe.Pointer(&m[0])), uintptr(unsafe.Pointer(&n)), 0)
	}); err != nil || errno != 0 {
		return 0, 0, 0
	}
	in = int64(m[unix.SK_MEMINFO_RMEM_ALLOC]) + int64(m[unix.SK_MEMINFO_BACKLOG])
	out = int64(m[unix.SK_MEMINFO_WMEM_QUEUED])
	return in, out, in + out + int64(m[unix.SK_MEMINFO_FWD_ALLOC])
}

// Where the host's TCP memory is read: its use and the kernel's bounds,
// both in pages, IPv6's in them too. A network namespace of its own has no
// tcp_mem: no mark then.
const (
	sockstatFile = "/proc/net/sockstat"
	tcpMemFile   = "/proc/sys/net/ipv4/tcp_mem"
)

// stallMarks are the marks of a process of memory l: the host's TCP
// memory, and in a cgroup with a limit the two raycontrol's naive has
// (memory-v1 §5).
func stallMarks(l memlimit.Limits) func() []stallMark {
	stat := memlimit.StatFile(memlimit.System)
	throttle := l.Base()
	samples := []metrics.Sample{{Name: "/gc/heap/live:bytes"}, {Name: "/gc/heap/goal:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"}, {Name: "/gc/gomemlimit:bytes"}}
	return func() []stallMark {
		marks := make([]stallMark, 3)
		marks[0] = tcpMark(sockstatFile, tcpMemFile, int64(os.Getpagesize()))
		if throttle <= 0 || stat == "" {
			return marks
		}
		sock, err := memlimit.Sock(stat)
		if err != nil {
			return marks
		}
		metrics.Read(samples)
		v := func(i int) int64 {
			if samples[i].Value.Kind() != metrics.KindUint64 {
				return 0
			}
			return int64(min(samples[i].Value.Uint64(), math.MaxInt64/4))
		}
		live, goal, stacks, limit := v(0), v(1), v(2), v(3)
		marks[1] = stallMark{live + stacks + sock, limit / 100 * 85, limit / 100 * 70}
		marks[2] = stallMark{min(goal, limit) + stacks + sock, throttle / 100 * 95, throttle / 100 * 85}
		return marks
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
