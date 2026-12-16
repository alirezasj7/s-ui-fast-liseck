package masque

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

func TestDeviceProfile(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"vpn.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := x509.MarshalPKCS8PrivateKey(key)
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	secret := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
	p := Profile{HTTPVersion: 2, Server: "vpn.example", ServerPort: 443, Username: "7", TLS: map[string]any{"server_name": "vpn.example"}}
	profile, err := DeviceBundle(p, cert, secret)
	if err != nil || strings.Contains(string(profile), secret) {
		t.Fatal("bad bundle", err)
	}
	block, _ := pem.Decode([]byte(strings.Split(string(profile), "cert = ")[1]))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := deviceIssuer(secret, p.Server, 443)
	h := Inbound{deviceKey: ca.Public().(ed25519.PublicKey), users: map[string]User{"7": {Password: "test"}}}
	original := &tls.Config{}
	selected := &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return original, nil }}
	h.options.TLS = &option.InboundTLSOptions{Key: []string{secret}}
	h.options.PublicHost = p.Server
	h.options.PublicPort = p.ServerPort
	h.enableDevices(selected)
	active, err := selected.GetConfigForClient(nil)
	if err != nil || active.ClientAuth != tls.RequestClientCert || original.ClientAuth != tls.NoClientCert {
		t.Fatal("TLS callback lost client certificate request")
	}
	state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	if id, _, ok := h.deviceLogin(state); !ok || id != "7" {
		t.Fatal("login")
	}
	delete(h.users, "7")
	if _, _, ok := h.deviceLogin(state); ok {
		t.Fatal("deleted user")
	}
	h.users["7"] = User{}
	ca, _ = deviceIssuer(secret, p.Server, 444)
	h.deviceKey = ca.Public().(ed25519.PublicKey)
	if _, _, ok := h.deviceLogin(state); ok {
		t.Fatal("wrong port")
	}
}
