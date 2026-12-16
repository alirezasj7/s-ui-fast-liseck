package masque

import (
	"bufio"
	"bytes"
	"testing"
)

func TestMASQUEHTTP2BurstBatching(t *testing.T) {
	stream := &h2Stream{output: make(chan *h2Frame, h2QueuePackets), done: make(chan struct{})}
	packet := make([]byte, H2MTU)
	for number := range 256 {
		packet[1] = byte(number)
		if _, err := stream.WritePacket(packet); err != nil {
			t.Fatal(err)
		}
	}
	var encoded bytes.Buffer
	var batches int
	for len(stream.output) != 0 {
		if err := stream.writeBatch(<-stream.output, func(data []byte) error {
			_, err := encoded.Write(data)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		batches++
	}
	if stream.drops.Load() != 0 || batches != (256+h2BatchPackets-1)/h2BatchPackets {
		t.Fatalf("unexpected burst handling: %d drops, %d batches", stream.drops.Load(), batches)
	}
	stream.input = bufio.NewReader(&encoded)
	for number := range 256 {
		n, err := stream.ReadPacket(packet)
		if err != nil || n != H2MTU || packet[1] != byte(number) {
			t.Fatalf("capsule %d was lost or reordered (size %d, error %v)", number, n, err)
		}
	}
}

func TestMASQUEHTTP2ContextFraming(t *testing.T) {
	// Discard unknown context IDs. Accept a legal two-byte encoding of zero
	// and a single-byte zero even if both capsules share the input buffer.
	var payload []byte
	for _, p := range [][]byte{{1, 42}, {0x40, 0, 7}, {0, 9}} {
		payload = append(payload, makeCapsule(capsuleDatagram, p)...)
	}
	s := h2Stream{input: bufio.NewReader(bytes.NewReader(payload))}
	for _, want := range []byte{7, 9} {
		b := make([]byte, 4)
		if n, err := s.ReadPacket(b); err != nil || n != 1 || b[0] != want {
			t.Fatalf("context frame: %d %d %v", n, b[0], err)
		}
	}
}

func TestMASQUEHTTP2FrameReuse(t *testing.T) {
	s := &h2Stream{output: make(chan *h2Frame, 16), done: make(chan struct{})}
	for round := range 50 {
		var want [][]byte
		for _, size := range []int{40, 62, 63, 124, 125, 508, 509, H2MTU} {
			packet := bytes.Repeat([]byte{byte(round + size)}, size)
			want = append(want, bytes.Clone(packet))
			if _, err := s.WritePacket(packet); err != nil {
				t.Fatal(err)
			}
			clear(packet)
		}
		var out bytes.Buffer
		for len(s.output) > 0 {
			err := s.writeBatch(<-s.output, func(data []byte) error {
				_, err := out.Write(data)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		s.input = bufio.NewReader(&out)
		for _, packet := range want {
			var got [H2MTU]byte
			n, err := s.ReadPacket(got[:])
			if err != nil || !bytes.Equal(packet, got[:n]) {
				t.Fatalf("packet size %d: %v", len(packet), err)
			}
		}
	}
	if _, err := s.WritePacket(make([]byte, H2MTU+1)); err != nil || len(s.output) != 0 {
		t.Fatal("oversized frame queued")
	}
}
