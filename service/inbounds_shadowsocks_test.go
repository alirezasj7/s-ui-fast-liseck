package service

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
)

const ss2022Method = "2022-blake3-aes-128-gcm"

func TestSS2022UDPPaddingRoundTrip(t *testing.T) {
	s := enableTestService(t)
	serverKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	userKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 16))
	key32 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	methods := map[string]string{
		"aes256": "2022-blake3-aes-256-gcm",
		"chacha": "2022-blake3-chacha20-poly1305",
	}

	ports := make(map[string]int)
	var reservations []net.Listener
	for _, tag := range []string{"single", "multi", "default", "aes256", "chacha"} {
		// Reserve distinct ports until all listeners have been picked.
		reservation, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { reservation.Close() })
		reservations = append(reservations, reservation)
		ports[tag] = reservation.Addr().(*net.TCPAddr).Port
	}
	db := database.GetDB()
	configFor := func(tag string, id uint, padding any) string {
		t.Helper()
		data := map[string]any{
			"id": id, "tag": tag, "type": "shadowsocks",
			"listen": "127.0.0.1", "listen_port": ports[tag],
			"method": ss2022Method, "password": serverKey,
		}
		if method, ok := methods[tag]; ok {
			data["method"], data["password"] = method, key32
		}
		switch size := padding.(type) {
		case bool:
			data["udp_padding_1510"] = size
		case int:
			data["udp_padding_size"] = size
		}
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	idFor := func(tag string) uint {
		t.Helper()
		var inbound model.Inbound
		if err := db.Where("tag = ?", tag).First(&inbound).Error; err != nil {
			t.Fatal(err)
		}
		return inbound.Id
	}
	checkLoaded := func(tag, field string, want any) {
		t.Helper()
		// The detail API uses this exact service method to reload the edit form.
		rows, err := s.Get(strconv.FormatUint(uint64(idFor(tag)), 10))
		if err != nil {
			t.Fatal(err)
		}
		if len(*rows) != 1 {
			t.Fatalf("loaded %d inbounds for %s", len(*rows), tag)
		}
		got := (*rows)[0][field]
		if got != want {
			t.Fatalf("%s restored padding = %v, want %v", tag, got, want)
		}
	}
	saveInbound(t, s, "new", configFor("single", 0, true))
	saveInbound(t, s, "new", configFor("multi", 0, nil))
	saveInbound(t, s, "new", configFor("default", 0, nil))
	saveInbound(t, s, "new", configFor("aes256", 0, 1600))
	saveInbound(t, s, "new", configFor("chacha", 0, 1300))
	checkLoaded("single", "udp_padding_1510", true)
	checkLoaded("multi", "udp_padding_size", nil)
	saveInbound(t, s, "edit", configFor("multi", idFor("multi"), 1400))
	checkLoaded("multi", "udp_padding_size", float64(1400))
	checkLoaded("default", "udp_padding_size", nil)

	client := model.Client{
		Name: "ss-padding-user", Enable: true,
		Inbounds: json.RawMessage(fmt.Sprintf("[%d]", idFor("multi"))),
		Config:   json.RawMessage(fmt.Sprintf(`{"shadowsocks16":{"name":"ss-padding-user","password":%q}}`, userKey)),
	}
	if err := db.Create(&client).Error; err != nil {
		t.Fatal(err)
	}
	dbPath := db.Name()
	if err := db.Raw("PRAGMA database_list").Row().Scan(new(int), new(string), &dbPath); err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	if err := database.OpenDB(dbPath); err != nil {
		t.Fatal(err)
	}
	db = database.GetDB()
	checkLoaded("single", "udp_padding_1510", true)
	checkLoaded("multi", "udp_padding_size", float64(1400))
	checkLoaded("default", "udp_padding_size", nil)

	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udpEcho.Close() })
	go func() {
		payload := make([]byte, 2048)
		for {
			n, peer, err := udpEcho.ReadFromUDP(payload)
			if err != nil {
				return
			}
			udpEcho.WriteToUDP(payload[:n], peer)
		}
	}()

	config, err := (&ConfigService{}).getConfig(`{"log":{"level":"error"},"route":{"final":"direct"}}`, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, reservation := range reservations {
		reservation.Close()
	}
	if err := corePtr.Start(*config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { corePtr.Stop() })

	message := bytes.Repeat([]byte{0x24}, 64)
	checkUDP := func(tag, password string, size int) {
		t.Helper()
		method := methods[tag]
		if method == "" {
			method = ss2022Method
		}
		clientMethod, err := shadowaead_2022.NewWithPassword(method, password, nil)
		if err != nil {
			t.Fatal(err)
		}
		socket, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ports[tag]})
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		socket.SetDeadline(time.Now().Add(3 * time.Second))
		wire := &measuredUDPSocket{UDPConn: socket}
		tunnel := clientMethod.DialPacketConn(wire)
		if _, err := tunnel.WriteTo(message, udpEcho.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		response := make([]byte, 2048)
		n, peer, err := tunnel.ReadFrom(response)
		if err != nil {
			t.Fatalf("%s: read response: %v", tag, err)
		}
		if !bytes.Equal(response[:n], message) || peer.String() != udpEcho.LocalAddr().String() {
			t.Fatalf("%s: bad decrypted echo (%d bytes from %s)", tag, n, peer)
		}
		if wire.received != size {
			t.Fatalf("%s: UDP socket received %d bytes, want %d", tag, wire.received, size)
		}
		t.Logf("%s: received %d bytes on UDP socket, decrypted %d bytes", tag, wire.received, n)
	}
	const originalSize = 64 + 16 + 19 + 7 + 16 // message, separate header, fixed header, IPv4 address, GCM tag
	checkUDP("single", serverKey, 1510)
	checkUDP("multi", serverKey+":"+userKey, 1400)
	checkUDP("default", serverKey, originalSize)
	checkUDP("aes256", key32, 1600)
	checkUDP("chacha", key32, 1300)

	sessions := corePtr.GetInstance().SessionTracker().Sessions()
	tracked := false
	for _, session := range sessions {
		if session.Inbound == "multi" && session.User == client.Name && session.Outbound == "direct" &&
			session.Upload == int64(len(message)) && session.Download == int64(len(message)) {
			t.Log("panel session attributed the 64-byte upload and download to the assigned user")
			tracked = true
			break
		}
	}
	if !tracked {
		t.Fatal("missing routed Shadowsocks session and traffic counters for the panel user")
	}

	tcpEcho, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcpEcho.Close() })
	go func() {
		conn, err := tcpEcho.Accept()
		if err == nil {
			defer conn.Close()
			io.Copy(conn, conn)
		}
	}()
	method, err := shadowaead_2022.NewWithPassword(ss2022Method, serverKey+":"+userKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", ports["multi"]), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	tcp.SetDeadline(time.Now().Add(3 * time.Second))
	stream := method.DialEarlyConn(tcp, M.SocksaddrFromNet(tcpEcho.Addr()))
	if _, err := stream.Write(message); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(message))
	if _, err := io.ReadFull(stream, response); err != nil || !bytes.Equal(response, message) {
		t.Fatalf("TCP echo failed: %v", err)
	}

	// Edit while the panel core is live, then verify both persistence and the new socket.
	saveInbound(t, s, "edit", configFor("single", idFor("single"), 0))
	checkLoaded("single", "udp_padding_size", float64(0))
	checkLoaded("multi", "udp_padding_size", float64(1400))
	checkUDP("single", serverKey, originalSize)
}

type measuredUDPSocket struct {
	*net.UDPConn
	received int
}

func (s *measuredUDPSocket) Read(p []byte) (int, error) {
	n, err := s.UDPConn.Read(p)
	s.received = n
	return n, err
}
