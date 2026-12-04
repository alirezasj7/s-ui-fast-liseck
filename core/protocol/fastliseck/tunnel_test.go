//go:build with_gvisor

package fastliseck

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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
	t.Run("multiple devices on one account", func(t *testing.T) {
		testTunnelCarriesTCP(t, compactFrameSize, frameSize, 0)
	})
}

func testTunnelCarriesTCP(t *testing.T, wireSizes ...int) {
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
	peers := make([]Peer, len(wireSizes))
	for i := range wireSizes {
		peers[i], err = opts.DevicePeer(1, "test-user", uint8(i+1))
		if err != nil {
			t.Fatal(err)
		}
	}
	users, err := json.Marshal(peers)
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
	  "inbounds":[{"type":"fast-liseck","tag":"vpn","listen_port":%d,"private_key":%q,"redundant_send":true,"users":%s}],
	  "outbounds":[{"type":"direct","tag":"direct"}],
	  "route":{"rules":[{"inbound":"vpn","auth_user":"test-user","action":"route","outbound":"direct","override_address":"127.0.0.1","override_port":%d}]}
	}`, port, opts.PrivateKey, users, origin.Listener.Addr().(*net.TCPAddr).Port)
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

	clients := make([]*http.Client, len(wireSizes))
	for i, wireSize := range wireSizes {
		clients[i] = startTunnelClient(t, ctx, opts, uint8(i+1), wireSize, port, peers[i].Address, key.PublicKey())
	}
	t.Run("connected devices", func(t *testing.T) {
		for i, client := range clients {
			t.Run(fmt.Sprintf("device %d", i+1), func(t *testing.T) {
				t.Parallel()
				for range 2 {
					response, err := client.Get("http://9.9.9.9/")
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(response.Body)
					_ = response.Body.Close()
					if err != nil || string(body) != document {
						t.Fatalf("unexpected tunneled response of %d bytes: %v", len(body), err)
					}
				}
			})
		}
	})
}

func startTunnelClient(t *testing.T, ctx context.Context, opts Options, slot uint8, wireSize, port int, address netip.Addr, serverKey *ecdh.PublicKey) *http.Client {
	t.Helper()
	stack, err := wireguard.NewDevice(wireguard.DeviceOptions{
		Context: ctx, Logger: log.NewNOPFactory().Logger(), MTU: MTU,
		Address: []netip.Prefix{netip.PrefixFrom(address, 32)},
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
	t.Cleanup(client.Close)
	clientKey, _, err := deviceIdentity(opts.PrivateKey, 1, slot)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n", clientKey.Bytes(), serverKey.Bytes(), port)); err != nil {
		t.Fatal(err)
	}
	if err = client.Up(); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return stack.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 12 * time.Second}
}
