package congestion

import (
	"math"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

const (
	maxBurstPackets = 10
)

// Pacer implements a token bucket pacing algorithm.
type Pacer struct {
	budgetAtLastSent congestion.ByteCount
	maxDatagramSize  congestion.ByteCount
	lastSentTime     monotime.Time
	getBandwidth     func() congestion.ByteCount // in bytes/s
}

func NewPacer(initialMaxDatagramSize congestion.ByteCount, getBandwidth func() congestion.ByteCount) *Pacer {
	p := &Pacer{
		budgetAtLastSent: maxBurstPackets * initialMaxDatagramSize,
		maxDatagramSize:  initialMaxDatagramSize,
		getBandwidth:     getBandwidth,
	}
	return p
}

func (p *Pacer) SentPacket(sendTime monotime.Time, size congestion.ByteCount) {
	budget := p.Budget(sendTime)
	if size > budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	p.lastSentTime = sendTime
}

func (p *Pacer) Budget(now monotime.Time) congestion.ByteCount {
	if p.lastSentTime.IsZero() {
		return p.maxBurstSize()
	}
	// neko: in 128 bits. Bytes per second times nanoseconds overflowed 64
	// after 147 s idle at 500 Mbit/s into any value, and the guard caught
	// only negative ones: one below a packet left the connection without
	// budget while TimeUntilSend said it could send.
	delta := now.Sub(p.lastSentTime)
	if delta <= 0 {
		return Min(p.maxBurstSize(), p.budgetAtLastSent)
	}
	added := congestion.ByteCount(mulDiv(uint64(p.getBandwidth()), uint64(delta), 1e9))
	maxBurst := p.maxBurstSize()
	if added >= maxBurst {
		return maxBurst
	}
	return Min(maxBurst, p.budgetAtLastSent+added)
}

func (p *Pacer) maxBurstSize() congestion.ByteCount {
	return Max(
		// neko: in 128 bits, as Budget
		congestion.ByteCount(mulDiv(uint64(congestion.MinPacingDelay+time.Millisecond), uint64(p.getBandwidth()), 1e9)),
		maxBurstPackets*p.maxDatagramSize,
	)
}

// TimeUntilSend returns when the next packet should be sent.
// It returns the zero value of time.Time if a packet can be sent immediately.
func (p *Pacer) TimeUntilSend() monotime.Time {
	if p.budgetAtLastSent >= p.maxDatagramSize {
		return monotime.Time(0)
	}
	return p.lastSentTime.Add(Max(
		congestion.MinPacingDelay,
		time.Duration(math.Ceil(float64(p.maxDatagramSize-p.budgetAtLastSent)*1e9/
			float64(p.getBandwidth())))*time.Nanosecond,
	))
}

func (p *Pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	p.maxDatagramSize = s
}
