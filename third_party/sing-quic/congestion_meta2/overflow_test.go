package congestion

// neko: what the review of arngory/quic-go's congestion/bbr (the same code)
// found to overflow, and a negative RTT sample; its tests, on this package's
// calls.

import (
	"math"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// Bytes from a rate and a time: bits per second times nanoseconds overflows an
// int64 from 9.2e18, 1 Gbit/s over 9.2 s. The ack aggregation tracker asks this
// for its epoch, which reaches back to the last ACK before an idle period.
func TestBytesFromBandwidthAndTimeDelta(t *testing.T) {
	for _, c := range []struct {
		bw    Bandwidth
		delta time.Duration
		want  congestion.ByteCount
	}{
		{1e9, time.Millisecond, 125_000},
		{1e9, 30 * time.Second, 3_750_000_000},
		{500e6, 10 * time.Minute, 62_500_000 * 600},
		{0, time.Hour, 0},
	} {
		if got := bytesFromBandwidthAndTimeDelta(c.bw, c.delta); got != c.want {
			t.Errorf("%d bit/s over %s: %d bytes, want %d", c.bw, c.delta, got, c.want)
		}
	}
}

func TestBDPFromRttAndBandwidth(t *testing.T) {
	if got := bdpFromRttAndBandwidth(56*time.Millisecond, 500e6); got != 3_500_000 {
		t.Errorf("56 ms at 500 Mbit/s: %d", got)
	}
	if got := bdpFromRttAndBandwidth(10*time.Second, 10e9); got != 12_500_000_000 {
		t.Errorf("10 s at 10 Gbit/s: %d", got)
	}
}

// After a long idle period the pacer's budget is a full burst. Bytes per second
// times nanoseconds overflowed after 147 s at 500 Mbit/s, into any value: one
// below a packet left the connection without budget while TimeUntilSend said
// it could send, which spins its run loop until the product wraps past it.
func TestPacerAfterIdle(t *testing.T) {
	const rate = congestion.ByteCount(62_500_000) // 500 Mbit/s
	p := NewPacer(1200, func() congestion.ByteCount { return rate })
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

// rttStats is the least congestion.RTTStatsProvider: a min RTT.
type rttStats struct{ min time.Duration }

func (r *rttStats) MinRTT() time.Duration                { return r.min }
func (r *rttStats) LatestRTT() time.Duration             { return r.min }
func (r *rttStats) SmoothedRTT() time.Duration           { return r.min }
func (r *rttStats) MeanDeviation() time.Duration         { return 0 }
func (r *rttStats) MaxAckDelay() time.Duration           { return 0 }
func (r *rttStats) PTO(bool) time.Duration               { return 3 * r.min }
func (r *rttStats) UpdateRTT(sendDelta, _ time.Duration) { r.min = sendDelta }
func (r *rttStats) SetMaxAckDelay(time.Duration)         {}
func (r *rttStats) SetInitialRTT(time.Duration)          {}

func newTestSender() *bbrSender {
	b := NewBbrSenderWithProfile(1200, ProfileStandard)
	b.SetRTTStatsProvider(&rttStats{min: 10 * time.Millisecond})
	return b
}

// A connection with a 1 Gbit/s estimate goes quiet for 30 s, then an ACK comes:
// the ack aggregation epoch reaches back over the pause. Before the fix the
// expected bytes came out negative and about a gigabyte of "extra acked" went
// into the ack height filter, and from there into the window for 10 rounds.
func TestAckHeightAfterPause(t *testing.T) {
	b := newTestSender()
	b.maxBandwidth.Update(Bandwidth(1e9), b.roundTripCount)
	b.isAtFullBandwidth = true
	b.enterProbeBandwidthMode(monotime.Time(time.Hour))

	now := monotime.Time(time.Hour)
	var inFlight congestion.ByteCount
	for pn := range congestion.PacketNumber(2) {
		b.OnPacketSent(now, inFlight, pn, 1200, true)
		inFlight += 1200
	}
	ack := func(pn congestion.PacketNumber) {
		b.OnCongestionEventEx(inFlight, now, []congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 1200}}, nil)
		inFlight -= 1200
	}
	now = now.Add(10 * time.Millisecond)
	ack(0)
	now = now.Add(30 * time.Second)
	ack(1)
	if h := b.sampler.MaxAckHeight(); h >= 10*1200 {
		t.Errorf("ack height %d after the pause", h)
	}
	if w := b.GetCongestionWindow(); w >= 1<<20 {
		t.Errorf("window %d after the pause", w)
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

func TestPacerMaxBurstSize(t *testing.T) {
	// 2 ms at the rate, or 10 packets, whichever is more
	for _, c := range []struct{ rate, want congestion.ByteCount }{
		{62_500_000, 125_000},
		{1_000_000, 12_000},
		{1 << 50, 1 << 50 / 500}, // a rate that overflowed int64 times nanoseconds
	} {
		p := NewPacer(1200, func() congestion.ByteCount { return c.rate })
		if got := p.maxBurstSize(); got != c.want {
			t.Errorf("at %d B/s: %d, want %d", c.rate, got, c.want)
		}
	}
}

// An ACK whose time is earlier than the send time of a packet it acknowledges
// (quic-go takes the receive time of the packet that carried it, and sends
// while that packet waits to be processed) gives no RTT sample: a negative one
// would have become the min RTT for 10 s.
func TestNegativeRTTSample(t *testing.T) {
	b := newTestSender()
	t0 := monotime.Time(time.Hour)
	b.OnPacketSent(t0, 0, 0, 1200, true)
	b.OnPacketSent(t0.Add(5*time.Millisecond), 1200, 1, 1200, true)
	b.OnCongestionEventEx(2400, t0.Add(10*time.Millisecond), []congestion.AckedPacketInfo{{PacketNumber: 0, BytesAcked: 1200}}, nil)
	if b.minRtt != 10*time.Millisecond {
		t.Fatalf("min RTT %s, want 10ms", b.minRtt)
	}

	// sent at 20 ms, with 1 still in flight; acknowledged by an ACK received at 15 ms
	b.OnPacketSent(t0.Add(20*time.Millisecond), 1200, 2, 1200, true)
	b.OnCongestionEventEx(2400, t0.Add(15*time.Millisecond), []congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 1200}}, nil)
	if b.minRtt != 10*time.Millisecond || b.getMinRtt() <= 0 {
		t.Fatalf("min RTT %s after an ACK earlier than the send, want 10ms", b.minRtt)
	}
}

// A saturated BDP times a gain is past int64, which the conversion to a
// byte count leaves undefined (amd64 gives MinInt64, and the window fell to
// its minimum); the target stops at 2^62.
func TestTargetWindowSaturatedBDP(t *testing.T) {
	b := newTestSender()
	b.maxBandwidth.Update(infBandwidth, b.roundTripCount)
	b.minRtt = time.Duration(math.MaxInt64)
	if got := b.getTargetCongestionWindow(defaultHighGain); got != 1<<62 {
		t.Fatalf("target %d, want 1<<62", got)
	}
}
