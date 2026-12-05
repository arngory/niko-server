package hysteria2

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	aTLS "github.com/sagernet/sing/common/tls"
)

// Without a realm, the server's salamander is a socket under quic-go, with
// ObfsConnFilter between them (neko): a client's QUIC packet of 1452 bytes,
// 1460 on the wire, reaches the filter whole and plain. Reading into quic-go's
// buffer of 1452 bytes, as upstream's ReadFrom does, cut a client's packet of
// more than 1444 (P-6); and a packet codec in quic-go (6fa4bb8 on upstream's
// dev line) would leave the filter no plain packets.
func TestServiceSalamanderUnderQUIC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan []byte, 8)
	service, err := NewService[string](ServiceOptions{
		Context:            ctx,
		Logger:             logger.NOP(),
		TLSConfig:          &stdServerConfig{config: &tls.Config{}},
		SalamanderPassword: "password",
		ObfsConnFilter: func(conn net.PacketConn) net.PacketConn {
			return &recordingConn{PacketConn: conn, seen: seen}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Start(server); err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	client := NewSalamanderConn(udp, []byte("password"))
	packet := make([]byte, 1452)
	rand.Read(packet)
	packet[0] = 0xc0                          // a long header, an Initial
	binary.BigEndian.PutUint32(packet[1:], 1) // QUIC v1
	packet[5] = 8                             // its destination ID's length
	sent := bytes.Clone(packet)               // apart from the buffer the writer gets
	if _, err := client.WriteTo(packet, server.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-seen:
		if !bytes.Equal(got, sent) {
			t.Fatalf("the filter got %d bytes, want the client's %d plain", len(got), len(sent))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ObfsConnFilter's conn read nothing: the obfuscation is not under it")
	}
}

type recordingConn struct {
	net.PacketConn
	seen chan<- []byte
}

func (c *recordingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		select {
		case c.seen <- bytes.Clone(p[:n]):
		default:
		}
	}
	return n, addr, err
}

// stdServerConfig is the least aTLS.ServerConfig over a crypto/tls config.
type stdServerConfig struct{ config *tls.Config }

func (c *stdServerConfig) ServerName() string                  { return c.config.ServerName }
func (c *stdServerConfig) SetServerName(name string)           { c.config.ServerName = name }
func (c *stdServerConfig) NextProtos() []string                { return c.config.NextProtos }
func (c *stdServerConfig) SetNextProtos(p []string)            { c.config.NextProtos = p }
func (c *stdServerConfig) HandshakeTimeout() time.Duration     { return 0 }
func (c *stdServerConfig) SetHandshakeTimeout(time.Duration)   {}
func (c *stdServerConfig) STDConfig() (*aTLS.STDConfig, error) { return c.config, nil }
func (c *stdServerConfig) Client(net.Conn) (aTLS.Conn, error)  { return nil, net.ErrClosed }
func (c *stdServerConfig) Clone() aTLS.Config                  { return &stdServerConfig{config: c.config.Clone()} }
func (c *stdServerConfig) Start() error                        { return nil }
func (c *stdServerConfig) Close() error                        { return nil }
func (c *stdServerConfig) Server(net.Conn) (aTLS.Conn, error)  { return nil, net.ErrClosed }
