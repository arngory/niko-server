package congestion

// neko: the overflows congestion_meta2's pacer had, in Brutal's pacer, which
// has the same arithmetic.

import (
	"math"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// After a long idle period the pacer's budget is a full burst. Bytes per second
// times nanoseconds overflowed after 2^63/rate ns idle (147 s at 500 Mbit/s),
// into any value: near 2^64/rate (295 s) it is under a packet, so the
// connection had no budget while TimeUntilSend said it could send.
func TestPacerAfterIdle(t *testing.T) {
	const rate = congestion.ByteCount(62_500_000) // 500 Mbit/s
	p := newPacer(1200, func() congestion.ByteCount { return rate })
	now := monotime.Time(time.Hour)
	p.SentPacket(now, 1<<20) // the budget is used up
	if p.budgetAtLastSent != 0 {
		t.Fatalf("budget %d after a large send", p.budgetAtLastSent)
	}
	// 2^64 / 62.5e6 ns, rounded up: the product wraps to 40448384, which is 0 bytes
	const wraps = 295_147_905_180 * time.Nanosecond
	for _, idle := range []time.Duration{time.Second, 3 * time.Minute, wraps, 7 * time.Minute, 10 * time.Hour} {
		if got, want := p.Budget(now.Add(idle)), p.maxBurstSize(); got != want {
			t.Errorf("after %s: budget %d, want a full burst %d", idle, got, want)
		}
	}
}

func TestPacerMaxBurstSize(t *testing.T) {
	// 4 ms at the rate, or 10 packets, whichever is more
	for _, c := range []struct{ rate, want congestion.ByteCount }{
		{62_500_000, 250_000},
		{1_000_000, 12_000},
		{1 << 50, 1 << 50 / 250}, // a rate that overflowed int64 times nanoseconds
	} {
		p := newPacer(1200, func() congestion.ByteCount { return c.rate })
		if got := p.maxBurstSize(); got != c.want {
			t.Errorf("at %d B/s: %d, want %d", c.rate, got, c.want)
		}
	}
}

func TestMulDiv(t *testing.T) {
	for _, c := range []struct{ a, b, c, want uint64 }{
		{3, 4, 2, 6},
		{1 << 62, 1 << 40, 1 << 40, 1 << 62},               // a*b over 64 bits, the quotient within
		{math.MaxUint64, math.MaxUint64, 2, math.MaxInt64}, // the quotient over 64 bits: saturated
		{math.MaxUint64, 1, 1, math.MaxInt64},              // within 64 bits but over int64: saturated
	} {
		if got := mulDiv(c.a, c.b, c.c); got != c.want {
			t.Errorf("mulDiv(%d, %d, %d) = %d, want %d", c.a, c.b, c.c, got, c.want)
		}
	}
}
