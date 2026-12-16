//go:build with_gvisor

package service

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/core/protocol/masque"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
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
		summaries, err := s.GetAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(*summaries) != 1 {
			t.Fatalf("expected one inbound summary, got %d", len(*summaries))
		}
		version, err := json.Marshal((*summaries)[0]["http_version"])
		if err != nil || string(version) != "2" {
			t.Fatalf("expected the client list to receive HTTP version 2, got %s (%v)", version, err)
		}
		if (*summaries)[0]["masque_secret"] != nil {
			t.Fatal("inbound summary must not expose the MASQUE key")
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
	for _, version := range []int{2, 3} {
		t.Run(fmt.Sprintf("HTTP%d", version), func(t *testing.T) {
			testMASQUEPanelRoundTrip(t, version)
		})
	}
}

func testMASQUEPanelRoundTrip(t *testing.T, version int) {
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
	var port int
	if version == 2 {
		reservation, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = reservation.Addr().(*net.TCPAddr).Port
		reservation.Close()
	} else {
		reservation, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		port = reservation.LocalAddr().(*net.UDPAddr).Port
		reservation.Close()
	}
	saveInbound(t, s, "new", string(toJSON(map[string]any{
		"type": masque.Type, "tag": "vpn", "listen": "127.0.0.1", "listen_port": port,
		"public_host": "127.0.0.1", "tls_id": certRecord.Id, "udp_padding_1510": version == 3, "http_version": version,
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
	if version == 2 {
		bundle, err := s.MasqueDeviceProfile(user.Id, in.Id)
		if err != nil || len(bundle) == 0 {
			t.Fatalf("device profile export failed: %v", err)
		}
	} else if _, err := s.MasqueDeviceProfile(user.Id, in.Id); err == nil {
		t.Fatal("device profile must require HTTP/2")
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
		t.Fatal(err)
	}
	defer corePtr.Stop()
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
	if err := options.UnmarshalJSONContext(ctx, toJSON(map[string]any{"outbounds": []any{outbound}})); err != nil {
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
	message := []byte("MASQUE UDP echo")
	if _, err := udp.Write(message); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(message))
	if _, err := io.ReadFull(udp, response); err != nil || !bytes.Equal(response, message) {
		t.Fatalf("routed MASQUE UDP echo failed: %v", err)
	}
	var directions [2]bool
	for _, row := range *corePtr.GetInstance().SessionTracker().GetStats() {
		if row.Resource == "user" && row.Tag == user.Name && row.Traffic >= int64(len(message)) {
			if row.Direction {
				directions[1] = true
			} else {
				directions[0] = true
			}
		}
	}
	if !directions[0] || !directions[1] {
		t.Fatal("panel did not attribute upload and download to the MASQUE account")
	}
}
