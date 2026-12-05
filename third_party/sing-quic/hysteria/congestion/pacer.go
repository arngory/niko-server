package congestion

import (
	"math"
	"math/bits"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

const (
	maxBurstPackets               = 10
	maxBurstPacingDelayMultiplier = 4
	minPacingDelay                = time.Millisecond
)

// The pacer implements a token bucket pacing algorithm.
type pacer struct {
	budgetAtLastSent congestion.ByteCount
	maxDatagramSize  congestion.ByteCount
	lastSentTime     monotime.Time
	getBandwidth     func() congestion.ByteCount // in bytes/s
}

func newPacer(initialMaxDatagramSize congestion.ByteCount, getBandwidth func() congestion.ByteCount) *pacer {
	p := &pacer{
		budgetAtLastSent: maxBurstPackets * initialMaxDatagramSize,
		maxDatagramSize:  initialMaxDatagramSize,
		getBandwidth:     getBandwidth,
	}
	return p
}

func (p *pacer) SentPacket(sendTime monotime.Time, size congestion.ByteCount) {
	budget := p.Budget(sendTime)
	if size > budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	p.lastSentTime = sendTime
}

func (p *pacer) Budget(now monotime.Time) congestion.ByteCount {
	if p.lastSentTime.IsZero() {
		return p.maxBurstSize()
	}
	// neko: in 128 bits, as congestion_meta2's pacer. Bytes per second
	// times nanoseconds since the last send overflowed 64 bits after
	// 2^63/rate ns idle (147 s at 500 Mbit/s) into any value, and the guard
	// caught only negative ones: one below a packet left the connection
	// without budget while TimeUntilSend said it could send.
	delta := now.Sub(p.lastSentTime)
	if delta <= 0 {
		return minByteCount(p.maxBurstSize(), p.budgetAtLastSent)
	}
	added := congestion.ByteCount(mulDiv(uint64(p.getBandwidth()), uint64(delta), 1e9))
	maxBurst := p.maxBurstSize()
	if added >= maxBurst {
		return maxBurst
	}
	return minByteCount(maxBurst, p.budgetAtLastSent+added)
}

func (p *pacer) maxBurstSize() congestion.ByteCount {
	return maxByteCount(
		// neko: in 128 bits, as Budget
		congestion.ByteCount(mulDiv(uint64(maxBurstPacingDelayMultiplier*minPacingDelay), uint64(p.getBandwidth()), 1e9)),
		maxBurstPackets*p.maxDatagramSize,
	)
}

// TimeUntilSend returns when the next packet should be sent.
// It returns the zero value of time.Time if a packet can be sent immediately.
func (p *pacer) TimeUntilSend() monotime.Time {
	if p.budgetAtLastSent >= p.maxDatagramSize {
		return monotime.Time(0)
	}
	diff := 1e9 * uint64(p.maxDatagramSize-p.budgetAtLastSent)
	bw := uint64(p.getBandwidth())
	// We might need to round up this value.
	// Otherwise, we might have a budget (slightly) smaller than the datagram size when the timer expires.
	d := diff / bw
	// this is effectively a math.Ceil, but using only integer math
	if diff%bw > 0 {
		d++
	}
	return p.lastSentTime.Add(maxDuration(congestion.MinPacingDelay, time.Duration(d)*time.Nanosecond))
}

func (p *pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	p.maxDatagramSize = s
}

// mulDiv returns a*b/c without overflowing in between, at most
// math.MaxInt64 (neko, a copy of congestion_meta2's).
func mulDiv(a, b, c uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi >= c {
		return math.MaxInt64
	}
	q, _ := bits.Div64(hi, lo, c)
	return min(q, math.MaxInt64)
}

func maxByteCount(a, b congestion.ByteCount) congestion.ByteCount {
	if a < b {
		return b
	}
	return a
}

func minByteCount(a, b congestion.ByteCount) congestion.ByteCount {
	if a < b {
		return a
	}
	return b
}
