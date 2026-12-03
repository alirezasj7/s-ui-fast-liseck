package fastliseck

import (
	"encoding/binary"

	"github.com/sagernet/wireguard-go/conn"
)

const frameSize = 1510
const headerSize = 6

type framedBind struct {
	conn.Bind
}

func (b *framedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	receivers, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, actual, err
	}
	for i, receive := range receivers {
		receivers[i] = func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
			n, err := receive(packets, sizes, endpoints)
			for i := range n {
				if sizes[i] != frameSize {
					sizes[i] = 0
					continue
				}
				frame := packets[i][:sizes[i]]
				if frame[0] != 0 || frame[1] != 0 || frame[2] != 0 || frame[5] != 0 {
					sizes[i] = 0
					continue
				}
				size := int(binary.BigEndian.Uint16(frame[3:5]))
				if size < 4 || size > frameSize-headerSize {
					sizes[i] = 0
					continue
				}
				copy(frame, frame[headerSize:headerSize+size])
				sizes[i] = size
			}
			return n, err
		}
	}
	return receivers, actual, nil
}

func (b *framedBind) Send(buffers [][]byte, endpoint conn.Endpoint, offset int) error {
	frames := make([][]byte, len(buffers))
	storage := make([]byte, len(buffers)*frameSize)
	for i, packet := range buffers {
		payload := packet[offset:]
		if len(payload) > frameSize-headerSize {
			return &oversizePacket{}
		}
		frame := storage[i*frameSize : (i+1)*frameSize : (i+1)*frameSize]
		binary.BigEndian.PutUint16(frame[3:5], uint16(len(payload)))
		copy(frame[headerSize:], payload)
		frames[i] = frame
	}
	return b.Bind.Send(frames, endpoint, 0)
}

type oversizePacket struct{}

func (*oversizePacket) Error() string { return "WireGuard payload exceeds the Fast Liseck frame" }
