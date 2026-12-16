package masque

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestGatewayEcho(t *testing.T) {
	ip := netip.MustParseAddr("10.192.2.13")
	for _, n := range []int{28, 33} {
		b := make([]byte, n)
		b[0], b[3], b[6], b[8], b[9], b[20], b[24], b[25] = 69, byte(n), 64, 64, 1, 8, 18, 52
		copy(b[12:], []byte{10, 192, 2, 13, 10, 192, 2, 1})
		binary.BigEndian.PutUint16(b[10:], echoChecksum(b[:20]))
		binary.BigEndian.PutUint16(b[22:], echoChecksum(b[20:]))
		if gatewayEcho(b, ip.Next()) {
			t.Fatal("spoof")
		}
		if !gatewayEcho(b, ip) || b[20] != 0 || b[15] != 1 || b[19] != 13 || echoChecksum(b[:20]) != 0 || echoChecksum(b[20:]) != 0 {
			t.Fatal("echo")
		}
		if gatewayEcho(b, ip) {
			t.Fatal("reply loop")
		}
	}
}
