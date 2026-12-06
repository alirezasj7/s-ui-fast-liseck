package masque

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
)

const (
	FrameSize     = 1510
	frameHeader   = 6
	frameMagic    = "FLMQ"
	MaxQUICPacket = FrameSize - frameHeader
)

// FrameConn carries QUIC over a fixed-size UDP datagram. The inner QUIC
// packet remains byte-for-byte unchanged and retains normal TLS security.
// Only net.PacketConn is exposed, so QUIC does not enable DF or UDP offloads
// on the underlying socket.
type FrameConn struct {
	net.PacketConn
}

func (c FrameConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var frame [FrameSize + 1]byte
	for {
		n, from, err := c.PacketConn.ReadFrom(frame[:])
		if err != nil {
			// Windows reports oversized UDP datagrams as an error instead of
			// returning a truncated datagram.
			if isMessageTooLong(err) {
				continue
			}
			return 0, nil, err
		}
		if n != FrameSize || string(frame[:4]) != frameMagic {
			continue
		}
		length := int(binary.BigEndian.Uint16(frame[4:frameHeader]))
		if length == 0 || length > MaxQUICPacket || length > len(p) {
			continue
		}
		return copy(p, frame[frameHeader:frameHeader+length]), from, nil
	}
}

func (c FrameConn) WriteTo(p []byte, to net.Addr) (int, error) {
	if len(p) == 0 || len(p) > MaxQUICPacket {
		return 0, errors.New("invalid QUIC packet length for MASQUE 1510")
	}
	var frame [FrameSize]byte
	copy(frame[:4], frameMagic)
	binary.BigEndian.PutUint16(frame[4:frameHeader], uint16(len(p)))
	copy(frame[frameHeader:], p)
	n, err := c.PacketConn.WriteTo(frame[:], to)
	if err != nil {
		return 0, err
	}
	if n != len(frame) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}
