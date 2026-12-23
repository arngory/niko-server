package protocol

import (
	"bytes"
	"testing"

	"github.com/sagernet/quic-go/quicvarint"
	"github.com/sagernet/sing/common/buf"
)

// The padding of a TCP response is zeros, not what the pooled buffer held:
// that is another connection's data, sent to whoever opened this one.
func TestWriteTCPResponsePaddingIsZero(t *testing.T) {
	secret := bytes.Repeat([]byte{0xa5}, 2048)
	for i := range 200 {
		// Every size class a response can take, dirty in the pool.
		var used []*buf.Buffer
		for size := 64; size <= 2048; size *= 2 {
			b := buf.NewSize(size)
			_, _ = b.Write(secret[:b.FreeLen()])
			used = append(used, b)
		}
		for _, b := range used {
			b.Release()
		}
		payload := []byte("answer")
		r := WriteTCPResponse(true, "", payload)
		got := bytes.Clone(r.Bytes())
		r.Release()
		// Status, an empty message, the padding with its length, the payload.
		rest := bytes.NewReader(got[2:])
		n, err := quicvarint.Read(quicvarint.NewReader(rest))
		if err != nil || got[0] != 0 || got[1] != 0 || rest.Len() != int(n)+len(payload) {
			t.Fatalf("response %d does not read: %v", i, err)
		}
		padding := got[len(got)-rest.Len() : len(got)-len(payload)]
		if c := len(padding) - bytes.Count(padding, []byte{0}); c > 0 {
			t.Fatalf("response %d: %d of %d bytes of padding are not zero", i, c, len(padding))
		}
		if !bytes.HasSuffix(got, payload) {
			t.Fatalf("response %d lost its payload", i)
		}
	}
}
