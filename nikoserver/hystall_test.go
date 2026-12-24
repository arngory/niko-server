//go:build linux

package nikoserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/arngory/niko-server/nikoserver/memlimit"
	M "github.com/sagernet/sing/common/metadata"
)

// Under pressure the backend resets a download whose client does not read
// and an upload whose destination does not, at both ends, and nothing
// else: not a download that moves, nor a stream that is idle.
func TestHy2StalledReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The destination: "d" sends without end, "u" reads no more.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ended := make(chan byte, 8) // the ends the destination sees, by kind
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				kind := make([]byte, 1)
				if _, err := io.ReadFull(c, kind); err != nil {
					return
				}
				switch kind[0] {
				case 'd':
					b := make([]byte, 32<<10)
					for err = nil; err == nil; _, err = c.Write(b) {
					}
				case 'u':
					for err = nil; err == nil; time.Sleep(20 * time.Millisecond) {
						_, err = c.Write([]byte{'.'}) // fails once reset
					}
				}
				ended <- kind[0]
			}()
		}
	}()
	echo, _ := echoPair(t)

	var out syncBuffer
	log := NewLogger("warn", &out)
	mem := newHyMem(64<<20, log)
	node := startHy2MasqMem(t, ctx, log, newHyLimits(), mem, nil, "u5", "password-five")
	open := func(addr net.Addr, first string) net.Conn {
		t.Helper()
		// A client each: a connection's window is one for its streams.
		c, err := node.client(t, ctx, "password-five").DialConn(ctx, M.ParseSocksaddr(addr.String()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if _, err := io.WriteString(c, first); err != nil {
			t.Fatal(err)
		}
		return c
	}
	stalled, moving, idle, upload := open(ln.Addr(), "d"), open(ln.Addr(), "d"), open(echo.Addr(), "x"), open(ln.Addr(), "u")
	if _, err := io.ReadFull(idle, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, moving)
	uploaded := make(chan error, 1)
	go func() {
		b := make([]byte, 32<<10)
		for {
			if _, err := upload.Write(b); err != nil {
				uploaded <- err
				return
			}
		}
	}()
	// The windows and the sockets fill: until the two stand still.
	still, last, since := time.Now().Add(30*time.Second), int64(-1), time.Now()
	for time.Since(since) < 500*time.Millisecond {
		if time.Now().After(still) {
			t.Fatal("the stalled streams still move")
		}
		time.Sleep(20 * time.Millisecond)
		var sum, full int64
		mem.stalls.mu.Lock()
		for f := range mem.stalls.flows {
			// The moving download is far past what a stalled one gets.
			if n := max(f.down.Load(), f.up.Load()); n > 1<<20 && n < 32<<20 {
				sum += n
				full++
			}
		}
		mem.stalls.mu.Unlock()
		if full != 2 || sum != last {
			last, since = sum, time.Now()
		}
	}

	start := time.Now()
	near, over := []stallMark{{60, 100, 80}}, []stallMark{{100 << 20, 90 << 20, 1}}
	mem.stalls.look(start, near)
	time.Sleep(300 * time.Millisecond)
	mem.stalls.look(start.Add(stallSoon-time.Second), over)
	if st := node.traffic(t).Stalls; st == nil || !st.Pressure || st.Evicted != 0 {
		t.Fatalf("before the grace: %+v, want pressure and no reset", st)
	}
	time.Sleep(300 * time.Millisecond)
	mem.stalls.look(start.Add(stallSoon), over)
	if st := node.traffic(t).Stalls; st == nil || st.Evicted != 2 {
		t.Fatalf("after it: %+v, want 2 resets", st)
	}

	_ = stalled.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, stalled); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the stalled download ended with %v, want a reset", err)
	}
	select {
	case <-uploaded:
	case <-time.After(5 * time.Second):
		t.Fatal("the stalled upload goes on")
	}
	seen := map[byte]int{}
	for range 2 {
		select {
		case k := <-ended:
			seen[k]++
		case <-time.After(5 * time.Second):
			t.Fatalf("the destination saw %v end, want both", seen)
		}
	}
	if seen['d'] != 1 || seen['u'] != 1 {
		t.Fatalf("the destination saw %v end, want one download and one upload", seen)
	}
	if _, err := io.WriteString(idle, "y"); err != nil {
		t.Fatal(err)
	}
	_ = idle.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(idle, make([]byte, 1)); err != nil {
		t.Fatalf("the idle stream: %v", err)
	}
	mem.stalls.mu.Lock()
	left := len(mem.stalls.flows)
	mem.stalls.mu.Unlock()
	if left != 2 {
		t.Fatalf("%d streams counted, want 2", left)
	}
	if l := out.String(); strings.Count(l, "2 TCP streams nobody read") != 1 || strings.Contains(l, "u5") || strings.Contains(l, "127.0.0.1") {
		t.Fatalf("the log: %q", l)
	}
}

// A direction waits from the look its socket first held enough, as long as
// it does and little goes through.
func TestStallWait(t *testing.T) {
	at := func(s int) time.Time { return time.Unix(int64(1000+s), 0) }
	type step struct {
		s           int
		held, moved int64
	}
	for name, c := range map[string]struct {
		steps      []step
		want, soon bool
	}{
		"still":              {[]step{{0, stallHeld, 5}, {15, stallHeld, 5}, {30, stallHeld, 5}}, true, true},
		"short of the grace": {[]step{{1, stallHeld, 5}, {30, stallHeld, 5}}, false, true},
		"just begun":         {[]step{{0, 0, 5}, {21, stallHeld, 5}, {30, stallHeld, 5}}, false, false},
		// Idle until now: what came just now does not count as waiting before.
		"idle, then a burst": {[]step{{0, 0, 5}, {29, 0, 5}, {30, 4 << 20, 5}}, false, false},
		"read out once":      {[]step{{0, stallHeld, 5}, {21, stallHeld - 1, 5}, {30, stallHeld, 5}}, false, false},
		"moves":              {[]step{{0, stallHeld, 0}, {15, stallHeld, stallMoved}, {30, stallHeld, stallMoved}}, false, true},
		// 10 KB/s, a quarter of a window of 256 KiB at a time.
		"slow":     {[]step{{0, stallHeld, 0}, {25, stallHeld, stallMoved}, {30, stallHeld, stallMoved + 64<<10}}, false, false},
		"trickles": {[]step{{0, stallHeld, 0}, {15, stallHeld, 1}, {30, stallHeld, stallMoved - 1}}, true, false},
	} {
		var f hyFlow
		for _, st := range c.steps {
			f.downWait.look(at(st.s), st.held, st.moved)
		}
		if _, got := f.stalled(at(30), passStalled); got != c.want {
			t.Errorf("%s: stalled %v, want %v", name, got, c.want)
		}
		if _, got := f.stalled(at(30), passStill); got != c.soon {
			t.Errorf("%s: still %v, want %v", name, got, c.soon)
		}
	}
}

// The user whose sockets hold the most gives first, the longest stalled of
// theirs first, down to the level; a round has a bound.
func TestPickStalled(t *testing.T) {
	now := time.Unix(1000, 0)
	flow := func(user string, ago time.Duration, held int64) *hyFlow {
		f := &hyFlow{user: user, held: held}
		if ago > 0 {
			f.downWait.since, f.downWait.still = now.Add(-ago), now.Add(-ago)
		}
		return f
	}
	trickle := func(user string, ago time.Duration, held int64) *hyFlow {
		f := flow(user, ago, held)
		f.downWait.still = now
		return f
	}
	a1, a2, a3 := flow("a", 40*time.Second, 10), flow("a", 60*time.Second, 10), flow("a", 50*time.Second, 10)
	b1, d1, d2 := flow("b", time.Hour, 15), flow("d", stallSoon, 25), flow("d", stallSoon-1, 25)
	h1, h2, h3 := trickle("h", 20*time.Second, 500), trickle("h", stallSoon, 500), trickle("h", stallSoon-1, 500)
	for name, c := range map[string]struct {
		flows     []*hyFlow
		want, off int64
		out       []*hyFlow
	}{
		"nothing":                   {[]*hyFlow{a1, a2, a3, b1}, 0, 100, nil},
		"the most first":            {[]*hyFlow{a1, a2, a3, b1}, 1, 100, []*hyFlow{a2}},
		"to the level":              {[]*hyFlow{a1, a2, a3, b1}, 15, 100, []*hyFlow{a2, a3}},
		"both over it":              {[]*hyFlow{a1, a2, a3, b1}, 25, 100, []*hyFlow{a2, a3, b1}},
		"the grace, then the still": {[]*hyFlow{d1, d2, a1, a2, a3}, 60, 100, []*hyFlow{a2, a3, d1}},
		// One whose streams trickle pays, not the others for them.
		"a hoarder": {[]*hyFlow{h1, h2, h3, a1, a2, a3, b1}, 900, 600, []*hyFlow{h1, h2}},
		// Another process holds the memory: who holds little keeps it.
		"in vain":          {[]*hyFlow{a1, a2, a3, b1}, 5000, 16 * 15, []*hyFlow{a2, a3}},
		"moves, all of it": {[]*hyFlow{flow("c", 0, 1000), b1}, 500, 500, nil},
	} {
		got := pickStalled(c.flows, now, c.want, c.off)
		if !slices.Equal(got, c.out) {
			t.Errorf("%s: picked", name)
			for _, f := range got {
				t.Errorf("  %s's %d, since %v", f.user, f.held, now.Sub(f.downWait.since))
			}
		}
	}
	var many []*hyFlow
	for range 3 * stallRound {
		many = append(many, flow("a", time.Minute, 10))
	}
	if n := len(pickStalled(many, now, 1<<30, 0)); n != stallRound {
		t.Errorf("a round of %d, want %d", n, stallRound)
	}
}

func TestStallLevel(t *testing.T) {
	for _, c := range []struct {
		held             []int64
		want, off, level int64
	}{
		{[]int64{30, 15}, 15, 160, 15},
		{[]int64{30, 15}, 25, 160, 10},
		{[]int64{100, 1, 1}, 50, 160, 50},
		{[]int64{30, 15}, 44, 1600, 100}, // nor nearly
		{[]int64{30, 15}, 45, 1600, 100}, // all of it is not enough
		{nil, 45, 1600, 100},
		// Many with little each, but the streams' all the same: each gives.
		{slices.Repeat([]int64{10}, 100), 500, 600, 5},
		{slices.Repeat([]int64{10}, 100), 990, 600, 3},
	} {
		held := map[string]int64{}
		for i, n := range c.held {
			held[strconv.Itoa(i)] = n
		}
		if got := stallLevel(held, c.want, c.off); got != c.level {
			t.Errorf("%v less %d: level %d, want %d", c.held, c.want, got, c.level)
		}
	}
}

// An upload moves as its destination takes it, not as the socket does:
// after the last write, and between two, the kernel sends what it queued.
func TestStallUploadProgress(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	d, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	_ = d.(*net.TCPConn).SetReadBuffer(64 << 10)
	s := newHyStalls(nil, nil)
	f, done := s.add("u5", c, c)
	defer done()
	b := make([]byte, 32<<10)
	for { // until the socket takes no more
		_ = c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := c.Write(b)
		f.up.Add(int64(n))
		if err != nil {
			break
		}
	}
	_ = c.(*net.TCPConn).CloseWrite()
	now, near := time.Now(), []stallMark{{60, 100, 80}}
	s.look(now, near)
	s.look(now.Add(stallSoon), near)
	if _, ok := f.stalled(now.Add(stallSoon), passStill); !ok {
		t.Fatalf("an upload nobody reads is not still: %+v", sockWaits(f.out))
	}
	// Reads some, and the kernel sends as much more.
	if _, err := io.CopyN(io.Discard, d, 512<<10); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for from := f.upWait.last; ; time.Sleep(10 * time.Millisecond) {
		s.look(now.Add(stallSoon), near)
		if f.upWait.last > from {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("what the destination took did not count")
		}
	}
	if _, ok := f.stalled(now.Add(stallSoon), passStill); ok {
		t.Fatal("an upload its destination reads is still")
	}
}

// The scanner runs on the marks it is given, until its context ends.
func TestStallWatch(t *testing.T) {
	looks := make(chan struct{}, 8)
	s := newHyStalls(nil, func() []stallMark {
		looks <- struct{}{}
		return []stallMark{{100, 90, 80}}
	})
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { s.watch(ctx); close(ended) }()
	for range 2 {
		select {
		case <-looks:
		case <-time.After(20 * time.Second):
			t.Fatal("no look")
		}
	}
	cancel()
	<-ended
	if !s.pressure.Load() {
		t.Error("no pressure at the mark")
	}
	if newHyMemFor(memlimit.Limits{MemTotal: 1 << 30}, nil).stalls.marks == nil {
		t.Error("a backend without marks")
	}
}

func TestUnitMarks(t *testing.T) {
	const mib = 1 << 20
	got := unitMarks(40*mib, 90*mib, 2*mib, 80*mib, 20*mib, 100*mib)
	want := []stallMark{
		{62 * mib, 80 * mib / 100 * 85, 80 * mib / 100 * 80},
		{102 * mib, 100 * mib / 100 * 95, 100 * mib / 100 * 90}, // the goal within the limit
	}
	if !slices.Equal(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
	if got := unitMarks(40*mib, 90*mib, 2*mib, 0, 20*mib, 100*mib)[0]; got.on != 0 {
		t.Errorf("no Go limit: %+v, want no mark", got)
	}
}

// Pressure starts at a mark's first value and lasts until its second; a
// mark of zeros is none.
func TestStallPressure(t *testing.T) {
	s := newHyStalls(nil, nil)
	for i, c := range []struct {
		used int64
		want bool
	}{{89, false}, {90, true}, {76, true}, {75, false}, {89, false}, {200, true}} {
		s.look(time.Now(), []stallMark{{}, {c.used, 90, 75}})
		if got := s.pressure.Load(); got != c.want {
			t.Errorf("look %d, %d used: pressure %v, want %v", i, c.used, got, c.want)
		}
	}
	s.look(time.Now(), []stallMark{{}, {}})
	if s.pressure.Load() {
		t.Error("pressure without a mark")
	}
}

// What an ended stream left queued to a destination that takes none of it
// does not hold the host's memory for long.
func TestDestLinger(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	d, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	_ = c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := c.Write(make([]byte, 32<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the destination took it all: %v", err)
	}
	pair := fmt.Sprintf(":%04X 0100007F:%04X ", c.LocalAddr().(*net.TCPAddr).Port, ln.Addr().(*net.TCPAddr).Port)
	queued := func() bool {
		b, err := os.ReadFile("/proc/self/net/tcp")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(b), pair)
	}
	out := lingerDest(c, 300*time.Millisecond)
	if !queued() {
		t.Fatal("the socket is not in /proc/net/tcp")
	}
	_ = out.Close()
	if !queued() {
		t.Fatal("what was queued went at once")
	}
	for end := time.Now().Add(10 * time.Second); queued(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("what was queued stays")
		}
	}
}

func TestTCPMark(t *testing.T) {
	dir := t.TempDir()
	stat, mem := filepath.Join(dir, "sockstat"), filepath.Join(dir, "tcp_mem")
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const good = "sockets: used 592\nTCP: inuse 14 orphan 0 tw 8 alloc 146 mem 773\nUDP: inuse 7 mem 807\n"
	write(stat, good)
	if m := tcpMark(stat, mem, 4096); m != (stallMark{}) {
		t.Errorf("no tcp_mem: %+v", m)
	}
	for _, c := range []struct {
		stat, mem string
		want      stallMark
	}{
		{good, "10000\t14000\t20000\n", stallMark{773 * 4096, 14000 * 4096 / 10 * 9, 10000 * 4096}},
		{good, "14000\t14000\t20000\n", stallMark{773 * 4096, 14000 * 4096 / 10 * 9, 10500 * 4096}}, // the least raised to the middle
		{good, "0 0 0\n", stallMark{}},
		{good, "1 2\n", stallMark{}},
		{good, "a b c\n", stallMark{}},
		{"UDP: inuse 7 mem 807\n", "10000 14000 20000\n", stallMark{}},
		{"TCP: inuse 14 mem x\n", "10000 14000 20000\n", stallMark{}},
	} {
		write(stat, c.stat)
		write(mem, c.mem)
		if m := tcpMark(stat, mem, 4096); m != c.want {
			t.Errorf("%q, %q: %+v, want %+v", c.stat, c.mem, m, c.want)
		}
	}
	// This host's own, when it has them.
	if _, err := os.Stat(tcpMemFile); err == nil {
		if m := tcpMark(sockstatFile, tcpMemFile, int64(os.Getpagesize())); m.on <= 0 || m.off <= 0 || m.off >= m.on {
			t.Errorf("this host's: %+v", m)
		}
	}
}

// What a look costs with many streams, each asked for its socket's memory.
func BenchmarkStallLook(b *testing.B) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	s := newHyStalls(NewLogger("error", new(bytes.Buffer)), nil)
	for range 10000 {
		s.add("u5", c, c)
	}
	for name, marks := range map[string][]stallMark{"far": {{1, 100, 80}}, "near": {{60, 100, 80}}} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				s.look(time.Now(), marks)
			}
		})
	}
}
