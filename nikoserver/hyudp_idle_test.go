package nikoserver

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// idleClientConn is the client's side of a UDP session: datagrams pushed to
// send go to the relay, and Close ends its reads.
type idleClientConn struct {
	send   chan M.Socksaddr
	closed chan struct{}
	once   sync.Once
}

func newIdleClientConn() *idleClientConn {
	return &idleClientConn{send: make(chan M.Socksaddr, 16), closed: make(chan struct{})}
}

func (c *idleClientConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	select {
	case d := <-c.send:
		b.Write([]byte("one way"))
		return d, nil
	case <-c.closed:
		return M.Socksaddr{}, net.ErrClosed
	}
}
func (c *idleClientConn) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	b.Release()
	return nil
}
func (c *idleClientConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *idleClientConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *idleClientConn) SetDeadline(time.Time) error      { return nil }
func (c *idleClientConn) SetReadDeadline(time.Time) error  { return nil }
func (c *idleClientConn) SetWriteDeadline(time.Time) error { return nil }

// A session that only sends (syslog, telemetry, one-way RTP: nothing comes
// back) lives on past udpIdle while the client sends; one silent both ways
// ends after it. Before v0.19.5 the first ended at udpIdle (2 minutes) too:
// only a datagram from a destination re-armed the socket's deadline.
func TestHysteriaUDPIdleBothWays(t *testing.T) {
	t.Setenv(unsafeAnyDestination, "1")
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	go func() {
		b := make([]byte, 64)
		for {
			if _, _, err := sink.ReadFrom(b); err != nil {
				return
			}
		}
	}()
	const idle = 400 * time.Millisecond
	o := &outbound{log: NewLogger("error", io.Discard), idle: idle}
	run := func(c *idleClientConn) <-chan error {
		done := make(chan error, 1)
		go func() { done <- o.relayUDP(context.Background(), c, M.ParseSocksaddr("203.0.113.1:1")) }()
		return done
	}
	to := M.ParseSocksaddr(sink.LocalAddr().String())

	sender := newIdleClientConn()
	defer sender.Close()
	ended := run(sender)
	for end := time.Now().Add(4 * idle); time.Now().Before(end); time.Sleep(idle / 4) {
		sender.send <- to
		select {
		case err := <-ended:
			t.Fatalf("a session that sends ended after %v: %v", time.Until(end), err)
		default:
		}
	}

	silent := newIdleClientConn()
	defer silent.Close()
	quiet := run(silent)
	silent.send <- to
	select {
	case <-quiet:
	case <-time.After(10 * idle):
		t.Fatal("a session silent both ways did not end")
	}
}
