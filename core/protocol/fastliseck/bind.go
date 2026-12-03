package fastliseck

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/wireguard-go/conn"
)

const frameSize = 1510
const compactFrameSize = 1360
const headerSize = 6

// framedBind owns the UDP socket so the six-byte outer header is decoded
// before WireGuard can interpret any part of it as a reserved field.
type framedBind struct {
	mu               sync.Mutex
	socket           *net.UDPConn
	defaultFrameSize int
	redundantSend    bool
}

var _ conn.Bind = (*framedBind)(nil)

func (b *framedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	socket, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.socket = socket
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		n, address, err := socket.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = 0
		if n != frameSize && n != compactFrameSize {
			return 1, nil
		}
		frame := packets[0][:n]
		if frame[0] != 0 || frame[1] != 0 || frame[2] != 0 || frame[5] != 0 {
			return 1, nil
		}
		size := int(binary.BigEndian.Uint16(frame[3:5]))
		if size < 4 || size > n-headerSize {
			return 1, nil
		}
		copy(frame, frame[headerSize:headerSize+size])
		sizes[0] = size
		endpoints[0] = udpEndpoint{netip.AddrPortFrom(address.Addr().Unmap(), address.Port()), n}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, uint16(socket.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *framedBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}

func (b *framedBind) Send(buffers [][]byte, endpoint conn.Endpoint, offset int) error {
	peer, ok := endpoint.(udpEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	socket := b.socket
	b.mu.Unlock()
	if socket == nil {
		return net.ErrClosed
	}
	var storage [frameSize]byte
	frame := storage[:peer.frameSize]
	for _, packet := range buffers {
		payload := packet[offset:]
		if len(payload) > len(frame)-headerSize {
			return errors.New("WireGuard payload exceeds the Fast Liseck frame")
		}
		binary.BigEndian.PutUint16(frame[3:5], uint16(len(payload)))
		copy(frame[headerSize:], payload)
		clear(frame[headerSize+len(payload):])
		if _, err := socket.WriteToUDPAddrPort(frame, peer.AddrPort); err != nil {
			return err
		}
		// In compact mode both copies fit within the path MTU. WireGuard
		// accepts the first authenticated copy and discards duplicates.
		if b.redundantSend && peer.frameSize == compactFrameSize {
			_, _ = socket.WriteToUDPAddrPort(frame, peer.AddrPort)
		}
	}
	return nil
}

func (b *framedBind) ParseEndpoint(address string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	size := b.defaultFrameSize
	if size == 0 {
		size = frameSize
	}
	return udpEndpoint{addr, size}, nil
}

func (*framedBind) BatchSize() int { return 1 }

func (*framedBind) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.New("Fast Liseck does not support UDP socket marks")
	}
	return nil
}

func (*framedBind) SetReservedForEndpoint(netip.AddrPort, [3]byte) {}

type udpEndpoint struct {
	netip.AddrPort
	frameSize int
}

func (udpEndpoint) ClearSrc()             {}
func (udpEndpoint) SrcToString() string   { return "" }
func (udpEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }
func (e udpEndpoint) DstToString() string { return e.String() }
func (e udpEndpoint) DstIP() netip.Addr   { return e.Addr() }
func (e udpEndpoint) DstToBytes() []byte {
	encoded, _ := e.MarshalBinary()
	return encoded
}
