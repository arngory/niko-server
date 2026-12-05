package nikoserver

import (
	"context"
	"crypto/tls"
	"testing"
	"time"
)

// A client may ask for any Hysteria-CC-RX, a uint64. On a node without
// up_mbps one of 2^63 or more was a negative rate in Brutal: its window
// below zero, the connection could not send, not even its auth answer. A
// rate past 100 Gbit/s means no link: the node sends with BBR, as for a
// client that names none.
func TestHysteriaHugeRx(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mem := newHyMem(64<<20, nil)
	node := hy2MasqNode(t, ctx, nil, mem, "u1", "password-one")
	from, _ := sinkTarget(t, true)
	for _, rx := range []string{"9223372036854775808", "18446744073709551615"} {
		r, err := dialRawHy2(t, ctx, node.server, []tls.CurveID{tls.X25519MLKEM768}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if st, err := r.tryAuthRx("password-one", rx); err != nil || st != 233 {
			t.Fatalf("Rx %s: auth %d %v", rx, st, err)
		}
		if n, _, _ := download(t, r, mem, from, time.Second); n == 0 {
			t.Errorf("Rx %s: the node sent nothing", rx)
		}
	}
}
