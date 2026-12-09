package masque

import (
	"bufio"
	"bytes"
	"testing"
)

func TestMASQUEHTTP2BurstBatching(t *testing.T) {
	stream := &h2Stream{output: make(chan []byte, h2QueuePackets), done: make(chan struct{})}
	packet := make([]byte, MTU)
	for number := range 256 {
		packet[1] = byte(number)
		if _, err := stream.WritePacket(packet); err != nil {
			t.Fatal(err)
		}
	}
	var encoded bytes.Buffer
	var batches int
	for len(stream.output) != 0 {
		encoded.Write(stream.drainBatch(nil, <-stream.output))
		batches++
	}
	if stream.drops.Load() != 0 || batches != (256+h2BatchPackets-1)/h2BatchPackets {
		t.Fatalf("unexpected burst handling: %d drops, %d batches", stream.drops.Load(), batches)
	}
	stream.input = bufio.NewReader(&encoded)
	for number := range 256 {
		n, err := stream.ReadPacket(packet)
		if err != nil || n != MTU || packet[1] != byte(number) {
			t.Fatalf("capsule %d was lost or reordered (size %d, error %v)", number, n, err)
		}
	}
}
