package fastliseck

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
)

func TestFastLiseckDeviceIdentityMatchesKernel(t *testing.T) {
	var server [32]byte
	for i := range server {
		server[i] = byte(i)
	}
	key, addr, err := deviceIdentity(base64.StdEncoding.EncodeToString(server[:]), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(key.Bytes())
	if addr.String() != "10.128.0.2" ||
		hex.EncodeToString(sum[:]) != "23f00d6913c004aaf0ca663315b32aec8bd27bc1dca4a75c94d1da31007b5b9b" {
		t.Fatal("device identity does not match the kernel WireGuard gateway")
	}
}

func TestFastLiseckProfileIdentity(t *testing.T) {
	server, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opt := Options{PrivateKey: base64.StdEncoding.EncodeToString(server.Bytes()), Port: 9091, PublicHost: "vpn.example.com"}
	p1, err := opt.Peer(1, "one")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := opt.Peer(2, "two")
	if err != nil {
		t.Fatal(err)
	}
	if p1.PublicKey == p2.PublicKey || p1.Address == p2.Address {
		t.Fatal("duplicate peer identity")
	}
	conf, err := opt.Profile(1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "Address = "+p1.Address.String()+"/32") ||
		!strings.Contains(string(conf), "Endpoint = vpn.example.com:9091") ||
		bytes.Contains(conf, []byte(opt.PrivateKey)) {
		t.Fatal("unexpected profile contents")
	}
	for line := range strings.SplitSeq(string(conf), "\n") {
		value, ok := strings.CutPrefix(line, "PrivateKey = ")
		if !ok {
			continue
		}
		raw, err := ParseKey(value)
		if err != nil {
			t.Fatal(err)
		}
		client, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		if base64.StdEncoding.EncodeToString(client.PublicKey().Bytes()) != p1.PublicKey {
			t.Fatal("exported client key does not match the live peer")
		}
		return
	}
	t.Fatal("missing client private key")
}

func TestFastLiseckDatagramCompatibility(t *testing.T) {
	bind := &framedBind{}
	receivers, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bind.Close() })
	socket, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	if err = socket.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	raw := bytes.Repeat([]byte{0x42}, 1296)
	raw[0], raw[1], raw[2], raw[3] = 4, 0, 0, 0
	frame := make([]byte, frameSize)
	binary.BigEndian.PutUint16(frame[3:5], uint16(len(raw)))
	copy(frame[6:], raw)
	packets := make([][]byte, bind.BatchSize())
	for i := range packets {
		packets[i] = make([]byte, 2048)
	}
	sizes, endpoints := make([]int, len(packets)), make([]conn.Endpoint, len(packets))
	ipv4 := receivers[0]
	reply := make([]byte, 2048)
	if _, err := socket.Write(raw); err != nil {
		t.Fatal(err)
	}
	if n, err := ipv4(packets, sizes, endpoints); err != nil || n != 1 || !bytes.Equal(packets[0][:sizes[0]], raw) {
		t.Fatalf("standard datagram was not received: n=%d size=%d err=%v", n, sizes[0], err)
	}
	if err := bind.Send([][]byte{raw}, endpoints[0], 0); err != nil {
		t.Fatal(err)
	}
	if n, err := socket.Read(reply); err != nil || !bytes.Equal(raw, reply[:n]) {
		t.Fatalf("standard reply was not preserved: n=%d err=%v", n, err)
	}
	if _, err := socket.Write(frame); err != nil {
		t.Fatal(err)
	}
	if n, err := ipv4(packets, sizes, endpoints); err != nil || n != 1 || !bytes.Equal(packets[0][:sizes[0]], raw) {
		t.Fatalf("frame was not decoded: n=%d size=%d err=%v", n, sizes[0], err)
	}
	if err := bind.Send([][]byte{raw}, endpoints[0], 0); err != nil {
		t.Fatal(err)
	}
	if n, err := socket.Read(reply); err != nil || !bytes.Equal(frame, reply[:n]) {
		t.Fatalf("incompatible frame: n=%d err=%v", n, err)
	}
}
