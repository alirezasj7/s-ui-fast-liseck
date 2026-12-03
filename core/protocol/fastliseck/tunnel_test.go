//go:build with_gvisor

package fastliseck

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/transport/wireguard"
	J "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
)

func TestFastLiseckTunnelCarriesTCP(t *testing.T) {
	t.Run("standard", func(t *testing.T) { testTunnelCarriesTCP(t, 0) })
	t.Run("legacy", func(t *testing.T) { testTunnelCarriesTCP(t, frameSize) })
	t.Run("compact", func(t *testing.T) { testTunnelCarriesTCP(t, compactFrameSize) })
}

func testTunnelCarriesTCP(t *testing.T, wireSize int) {
	document := strings.Repeat("over Fast Liseck\n", 4096)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, document)
	}))
	defer origin.Close()

	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	_ = listener.Close()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{PrivateKey: base64.StdEncoding.EncodeToString(key.Bytes())}
	peer, err := opts.Peer(1, "test-user")
	if err != nil {
		t.Fatal(err)
	}
	in := inbound.NewRegistry()
	RegisterInbound(in)
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	resolver := dns.NewTransportRegistry()
	local.RegisterTransport(resolver)
	ctx := box.Context(t.Context(), in, out, endpoint.NewRegistry(), resolver,
		service.NewRegistry(), certificate.NewRegistry())
	cfg := fmt.Appendf(nil, `{
	  "log":{"disabled":true},
	  "inbounds":[{"type":"fast-liseck","tag":"vpn","listen_port":%d,"private_key":%q,"redundant_send":true,"users":[{"name":"test-user","public_key":%q,"address":%q}]}],
	  "outbounds":[{"type":"direct","tag":"direct"}],
	  "route":{"rules":[{"inbound":"vpn","auth_user":"test-user","action":"route","outbound":"direct","override_address":"127.0.0.1","override_port":%d}]}
	}`, port, opts.PrivateKey, peer.PublicKey, peer.Address.String(), origin.Listener.Addr().(*net.TCPAddr).Port)
	parsed, err := J.UnmarshalExtendedContext[option.Options](ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	server, err := box.New(box.Options{Context: ctx, Options: parsed})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}

	stack, err := wireguard.NewDevice(wireguard.DeviceOptions{
		Context: ctx, Logger: log.NewNOPFactory().Logger(), MTU: MTU,
		Address: []netip.Prefix{netip.PrefixFrom(peer.Address, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = stack.Start(); err != nil {
		_ = stack.Close()
		t.Fatal(err)
	}
	var bind conn.Bind = &framedBind{defaultFrameSize: wireSize}
	if wireSize == 0 {
		bind = conn.NewStdNetBind(nil)
	}
	client := device.NewDevice(ctx, &guardedStack{Device: stack}, bind, &device.Logger{
		Verbosef: func(string, ...any) {}, Errorf: func(string, ...any) {},
	}, 1)
	defer client.Close()
	clientKey, _, err := peerIdentity(opts.PrivateKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n", clientKey.Bytes(), key.PublicKey().Bytes(), port)); err != nil {
		t.Fatal(err)
	}
	if err = client.Up(); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return stack.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 12 * time.Second}
	response, err := httpClient.Get("http://9.9.9.9/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != document {
		t.Fatalf("unexpected tunneled response of %d bytes: %v", len(body), err)
	}
}
