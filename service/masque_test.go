//go:build with_gvisor

package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/core/protocol/masque"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestMASQUEHTTP2ProfileSettings(t *testing.T) {
	s := enableTestService(t)
	db := database.GetDB()
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	tls := model.Tls{Name: "MASQUE test", Server: json.RawMessage(`{"enabled":true}`),
		Client: json.RawMessage(`{"server_name":"certificate.example"}`)}
	if err := db.Create(&tls).Error; err != nil {
		t.Fatal(err)
	}
	config := func(id uint, sni string) string {
		return fmt.Sprintf(`{"id":%d,"type":"masque","tag":"h2","listen":"127.0.0.1","listen_port":18443,"tls_id":%d,
			"public_host":"192.0.2.1","public_port":9443,"http_version":2,"server_name":%q,"udp_padding_1510":true}`, id, tls.Id, sni)
	}
	saveInbound(t, s, "new", config(0, "first.example"))
	var inbound model.Inbound
	if err := db.Where("tag = ?", "h2").First(&inbound).Error; err != nil {
		t.Fatal(err)
	}
	user := model.Client{Name: "masque-h2-user", Enable: true, Inbounds: json.RawMessage(fmt.Sprintf("[%d]", inbound.Id))}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	for _, sni := range []string{"first.example", "updated.example"} {
		if sni == "updated.example" {
			saveInbound(t, s, "edit", config(inbound.Id, sni))
		}
		var saved model.Inbound
		if err := db.First(&saved, inbound.Id).Error; err != nil {
			t.Fatal(err)
		}
		var settings masque.Options
		if err := json.Unmarshal(saved.Options, &settings); err != nil {
			t.Fatal(err)
		}
		if settings.HTTPVersion != 2 || settings.ServerName != sni || settings.UDPPadding1510 {
			t.Fatal("HTTP/2 settings or SNI did not persist")
		}
		raw, err := s.MasqueProfile(user.Id, inbound.Id)
		if err != nil {
			t.Fatal(err)
		}
		var profile masque.Profile
		if err := json.Unmarshal(raw, &profile); err != nil {
			t.Fatal(err)
		}
		if profile.HTTPVersion != 2 || profile.TLS["server_name"] != sni || profile.UDPPadding1510 ||
			profile.Server != "192.0.2.1" || profile.ServerPort != 9443 {
			t.Fatal("HTTP/2 profile did not preserve its server, public port and SNI")
		}
	}
}

func TestMASQUEPanelRoundTrip(t *testing.T) {
	testMASQUEPanelRoundTrip(t, false)
}

func TestMASQUEWorkerSpectrumRoundTrip(t *testing.T) {
	testMASQUEPanelRoundTrip(t, true)
}

func testMASQUEPanelRoundTrip(t *testing.T, spectrum bool) {
	s := enableTestService(t)
	db := database.GetDB()
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	httpOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "routed via MASQUE")
	}))
	defer httpOrigin.Close()
	cert := httpOrigin.TLS.Certificates[0]
	encodedCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	toJSON := func(value any) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	certRecord := model.Tls{Name: "masque-test",
		Server: toJSON(map[string]any{"enabled": true, "certificate": encodedCert,
			"key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))}),
		Client: toJSON(map[string]any{"server_name": "example.com", "certificate": encodedCert}),
	}
	if err := db.Create(&certRecord).Error; err != nil {
		t.Fatal(err)
	}
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		var data [1024]byte
		n, peer, err := udpEcho.ReadFromUDP(data[:])
		if err == nil {
			udpEcho.WriteToUDP(data[:n], peer)
		}
	}()
	var address net.Addr
	version := 3
	if spectrum {
		version = 2
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address = listener.Addr()
		listener.Close()
	} else {
		reservation, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address = reservation.LocalAddr()
		reservation.Close()
	}
	_, port, err := net.SplitHostPort(address.String())
	if err != nil {
		t.Fatal(err)
	}
	saveInbound(t, s, "new", string(toJSON(map[string]any{
		"type": masque.Type, "tag": "vpn", "listen": "127.0.0.1", "listen_port": json.Number(port),
		"public_host": "127.0.0.1", "tls_id": certRecord.Id, "udp_padding_1510": true, "http_version": version,
	})))
	var in model.Inbound
	if err := db.Where("tag = ?", "vpn").First(&in).Error; err != nil {
		t.Fatal(err)
	}
	detail, err := s.Get(itoa(in.Id))
	if err != nil || len(*detail) != 1 || (*detail)[0]["masque_secret"] != nil {
		t.Fatal("inbound detail must not expose the MASQUE key")
	}
	user := model.Client{Name: "masque-user", Enable: true, Inbounds: toJSON([]uint{in.Id})}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	profile, err := s.MasqueProfile(user.Id, in.Id)
	if err != nil {
		t.Fatal(err)
	}
	worker := MasqueWorkerService{}
	var ticket string
	var workerConfig masqueWorkerConfig
	if version == 2 {
		edge, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer edge.Close()
		go relayMASQUETestConnections(edge, address.String())
		workerConfig = masqueWorkerConfig{
			MasqueWorkerSettings: MasqueWorkerSettings{URL: "https://example.workers.dev", SpectrumInbound: in.Id,
				SpectrumHost: "127.0.0.1", SpectrumPort: uint16(edge.Addr().(*net.TCPAddr).Port)},
			Key: make([]byte, 32), SpectrumOrigin: address.String(),
		}
		if err := (&SettingService{}).saveSetting(masqueWorkerKey, string(toJSON(workerConfig))); err != nil {
			t.Fatal(err)
		}
		link, err := worker.Link(user.Id, in.Id, 1)
		if err != nil {
			t.Fatal(err)
		}
		_, ticket, _ = strings.Cut(link, "#")
		profile, err = worker.Profile(workerConfig.originKey(), ticket)
		if err != nil {
			t.Fatal(err)
		}
	}
	route := fmt.Sprintf(`{"log":{"level":"warn"},"route":{"rules":[
		{"inbound":"vpn","auth_user":"masque-user","network":"tcp","action":"route","outbound":"direct","override_address":"127.0.0.1","override_port":%d},
		{"inbound":"vpn","auth_user":"masque-user","network":"udp","action":"route","outbound":"direct","override_address":"127.0.0.1","override_port":%d},
		{"action":"reject"}]}}`, httpOrigin.Listener.Addr().(*net.TCPAddr).Port, udpEcho.LocalAddr().(*net.UDPAddr).Port)
	config, err := (&ConfigService{}).getConfig(route, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := corePtr.Start(*config); err != nil {
		if spectrum && strings.Contains(err.Error(), "this build does not enable HTTP/2 Extended CONNECT") {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	defer corePtr.Stop()
	message := []byte("MASQUE UDP echo")
	if version == 2 {
		testMASQUEH2Datagram(t, profile, httpOrigin.Client(), message)
	} else {
		testMASQUEH3RoundTrip(t, profile, httpOrigin, message)
	}
	if err := (&StatsService{}).SaveStats(true, 60); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&user, user.Id).Error; err != nil {
		t.Fatal(err)
	}
	if user.Up < int64(len(message)) || user.Down < int64(len(message)) {
		t.Fatal("panel did not attribute upload and download to the MASQUE account")
	}
	if ticket != "" {
		if err := db.Model(&user).Update("volume", user.Up+user.Down-1).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := (&ClientService{}).DepleteClients(); err != nil {
			t.Fatal(err)
		}
		if err := db.First(&user, user.Id).Error; err != nil || user.Enable {
			t.Fatal("quota depletion did not disable the MASQUE account")
		}
		if _, err := worker.Profile(workerConfig.originKey(), ticket); err == nil {
			t.Fatal("download still works after quota depletion")
		}
	}
}

func testMASQUEH3RoundTrip(t *testing.T, profile []byte, httpOrigin *httptest.Server, message []byte) {
	var outbound map[string]any
	if err := json.Unmarshal(profile, &outbound); err != nil {
		t.Fatal(err)
	}
	outbound["tag"], outbound["type"] = "masque", masque.ClientType
	egress := core.OutboundRegistry()
	masque.RegisterClient(egress)
	ctx := core.Context(t.Context(), core.InboundRegistry(), egress, core.EndpointRegistry(),
		core.DNSTransportRegistry(), core.ServiceRegistry(), core.CertificateProviderRegistry())
	var options option.Options
	clientJSON, err := json.Marshal(map[string]any{"outbounds": []any{outbound}})
	if err != nil {
		t.Fatal(err)
	}
	if err := options.UnmarshalJSONContext(ctx, clientJSON); err != nil {
		t.Fatal(err)
	}
	client, err := core.NewBox(core.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	proxy, ok := client.Outbound().Outbound("masque")
	if !ok {
		t.Fatal("expected a MASQUE outbound")
	}
	dialContext, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tcp, err := proxy.DialContext(dialContext, "tcp", M.ParseSocksaddr("192.0.2.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	tcp.SetDeadline(time.Now().Add(4 * time.Second))
	// A TLS record and HTTP reply through the real client stack exercise both
	// directions over the TCP route. Keep the origin certificate trusted.
	transport := httpOrigin.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(context.Context, string, string) (net.Conn, error) { return tcp, nil }
	web := &http.Client{Transport: transport, Timeout: 4 * time.Second}
	result, err := web.Get("https://192.0.2.1/")
	if err != nil {
		t.Fatal(err)
	}
	defer result.Body.Close()
	body, err := io.ReadAll(result.Body)
	if err != nil || string(body) != "routed via MASQUE" {
		t.Fatalf("routed MASQUE TCP reply failed: %v", err)
	}
	udp, err := proxy.DialContext(dialContext, "udp", M.ParseSocksaddr("192.0.2.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := udp.Write(message); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(message))
	if _, err := io.ReadFull(udp, response); err != nil || !bytes.Equal(response, message) {
		t.Fatalf("routed MASQUE UDP echo failed: %v", err)
	}
}

func testMASQUEH2Datagram(t *testing.T, raw []byte, originClient *http.Client, message []byte) {
	t.Helper()
	var profile masque.Profile
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	tlsConfig := originClient.Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsConfig.ServerName = profile.TLS["server_name"].(string)
	tlsConfig.NextProtos = []string{"h2"}
	address := net.JoinHostPort(profile.Server, strconv.Itoa(int(profile.ServerPort)))
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("the TCP relay did not preserve MASQUE TLS and ALPN")
	}
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := framer.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	hpackEncoder := hpack.NewEncoder(&block)
	for _, field := range []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: address},
		{Name: ":path", Value: profile.Path},
		{Name: ":protocol", Value: "connect-ip"},
		{Name: "capsule-protocol", Value: "?1"},
		{Name: "proxy-authorization", Value: "Basic " + base64.StdEncoding.EncodeToString([]byte(profile.Username+":"+profile.Password))},
	} {
		if err := hpackEncoder.WriteField(field); err != nil {
			t.Fatal(err)
		}
	}
	if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: block.Bytes()}); err != nil {
		t.Fatal(err)
	}
	readData := func() []byte {
		t.Helper()
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				t.Fatal(err)
			}
			switch frame := frame.(type) {
			case *http2.SettingsFrame:
				if !frame.IsAck() {
					if err := framer.WriteSettingsAck(); err != nil {
						t.Fatal(err)
					}
				}
			case *http2.MetaHeadersFrame:
				if frame.PseudoValue("status") != "200" {
					t.Fatalf("MASQUE HTTP/2 CONNECT: %s", frame.PseudoValue("status"))
				}
			case *http2.RSTStreamFrame:
				t.Fatalf("MASQUE HTTP/2 CONNECT reset: %s", frame.ErrCode)
			case *http2.DataFrame:
				return frame.Data()
			}
		}
	}
	readCapsule := func(reader *bytes.Reader) (uint64, []byte) {
		t.Helper()
		kind, err := quicvarint.Read(reader)
		if err != nil {
			t.Fatal(err)
		}
		size, err := quicvarint.Read(reader)
		if err != nil || size > 65535 {
			t.Fatalf("invalid MASQUE capsule length: %d (%v)", size, err)
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(reader, data); err != nil {
			t.Fatal(err)
		}
		return kind, data
	}
	kind, assignment := readCapsule(bytes.NewReader(readData()))
	if kind != 1 || len(assignment) != 7 || assignment[1] != 4 {
		t.Fatalf("unexpected IPv4 address assignment: %x", assignment)
	}
	packet := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(message))
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4Slice(assignment[2:6]), DstAddr: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	udp := header.UDP(ip.Payload())
	udp.Encode(&header.UDPFields{SrcPort: 49152, DstPort: 53, Length: uint16(len(ip.Payload()))})
	copy(udp.Payload(), message)
	capsule := quicvarint.Append([]byte{0}, uint64(len(packet)+1))
	capsule = append(append(capsule, 0), packet...)
	if err := framer.WriteData(1, false, capsule); err != nil {
		t.Fatal(err)
	}
	kind, data := readCapsule(bytes.NewReader(readData()))
	if kind != 0 || len(data) != 1+len(packet) || data[0] != 0 ||
		!bytes.Equal(header.UDP(header.IPv4(data[1:]).Payload()).Payload(), message) {
		t.Fatalf("unexpected MASQUE HTTP/2 UDP response: %x", data)
	}
}

func relayMASQUETestConnections(listener net.Listener, target string) {
	for {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer client.Close()
			origin, err := net.DialTimeout("tcp", target, 4*time.Second)
			if err != nil {
				return
			}
			defer origin.Close()
			go func() {
				defer origin.(*net.TCPConn).CloseWrite()
				io.Copy(origin, client)
			}()
			io.Copy(client, origin)
		}()
	}
}
