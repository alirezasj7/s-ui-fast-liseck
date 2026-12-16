package masque

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"
)

// Scope the client issuer to a TLS identity and public TCP socket.
// The private issuer key is never exported or persisted.
func deviceIssuer(key string, host string, port uint16) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(key))
	if block == nil || !strings.Contains(block.Type, "PRIVATE KEY") {
		return nil, errors.New("inline TLS key required")
	}
	mac := hmac.New(sha256.New, block.Bytes)
	fmt.Fprintf(mac, "sui-next-device-v1/%s/%d", host, port)
	return ed25519.NewKeyFromSeed(mac.Sum(nil)), nil
}

func (h *Inbound) enableDevices(c *tls.Config) {
	o := h.options
	if c.ClientAuth != tls.NoClientCert {
		return
	}
	port := o.PublicPort
	if port == 0 {
		port = o.ListenPort
	}
	key, err := deviceIssuer(strings.Join(o.TLS.Key, "\n"), o.PublicHost, port)
	if err != nil {
		return
	}
	h.deviceKey = key.Public().(ed25519.PublicKey)
	c.ClientAuth = tls.RequestClientCert
	// sing-box selects its original config for each handshake.
	if selectConfig := c.GetConfigForClient; selectConfig != nil {
		c.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			chosen, err := selectConfig(info)
			if err != nil || chosen == nil || chosen.ClientAuth != tls.NoClientCert {
				return chosen, err
			}
			next := chosen.Clone()
			next.ClientAuth = tls.RequestClientCert
			return next, nil
		}
	}
}

func (h *Inbound) deviceLogin(state *tls.ConnectionState) (string, string, bool) {
	if state == nil || len(state.PeerCertificates) != 1 || len(h.deviceKey) == 0 {
		return "", "", false
	}
	leaf := state.PeerCertificates[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) || !ed25519.Verify(h.deviceKey, leaf.RawTBSCertificate, leaf.Signature) {
		return "", "", false
	}
	id, ok := strings.CutPrefix(leaf.Subject.CommonName, "masque-client-")
	if !ok {
		return "", "", false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	u, ok := h.users[id]
	return id, u.Password, ok
}

func DeviceBundle(p Profile, cert, key string) ([]byte, error) {
	if p.HTTPVersion != 2 {
		return nil, errors.New("MASQUE HTTP/2 required")
	}
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		return nil, err
	}
	name, _ := p.TLS["server_name"].(string)
	server, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || server.VerifyHostname(name) != nil || time.Now().After(server.NotAfter) {
		return nil, errors.New("invalid server certificate or hostname")
	}
	issuer, err := deviceIssuer(key, p.Server, p.ServerPort)
	if err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "masque-client-" + p.Username}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	parent := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "S-UI device issuer"}, PublicKey: issuer.Public()}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, pub, issuer)
	if err != nil {
		return nil, err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	encode := func(kind string, data []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}))
	}
	return []byte(fmt.Sprintf(`[server]
address = %q
name = %q

[tun]
dns = "1.1.1.1"

[tls]
ca = """
%s"""
cert = """
%s"""
key = """
%s"""
`, net.JoinHostPort(p.Server, strconv.Itoa(int(p.ServerPort))), name, encode("CERTIFICATE", server.Raw), encode("CERTIFICATE", der), encode("PRIVATE KEY", raw))), nil
}
