package masque

import (
	"encoding/binary"
	"net/netip"
)

// Mobile MASQUE clients verify the first host of the assigned /24 before
// starting their TUN. Answer locally without forwarding private destinations.
func gatewayEcho(packet []byte, assigned netip.Addr) bool {
	if len(packet) < 28 || packet[0] != 0x45 || packet[9] != 1 || packet[20] != 8 || packet[21] != 0 ||
		int(binary.BigEndian.Uint16(packet[2:])) != len(packet) || binary.BigEndian.Uint16(packet[6:])&0xbfff != 0 {
		return false
	}
	src, dst, ok := ipv4Addresses(packet)
	if !ok || src != assigned {
		return false
	}
	gateway := assigned.As4()
	gateway[3] = 1
	if dst != netip.AddrFrom4(gateway) || echoChecksum(packet[:20]) != 0 || echoChecksum(packet[20:]) != 0 {
		return false
	}
	copy(packet[16:20], packet[12:16])
	copy(packet[12:16], gateway[:])
	packet[8] = 64
	packet[10], packet[11] = 0, 0
	binary.BigEndian.PutUint16(packet[10:], echoChecksum(packet[:20]))
	packet[20], packet[22], packet[23] = 0, 0, 0
	binary.BigEndian.PutUint16(packet[22:], echoChecksum(packet[20:]))
	return true
}

func echoChecksum(p []byte) uint16 {
	var sum uint32
	for len(p) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(p))
		p = p[2:]
	}
	if len(p) > 0 {
		sum += uint32(p[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}
