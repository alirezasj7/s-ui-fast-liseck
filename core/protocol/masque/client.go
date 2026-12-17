package masque

import (
	"context"
	stdtls "crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/wireguard"
	"github.com/sagernet/sing/common/control"
	J "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/yosida95/uritemplate/v3"
)

const ClientType = "masque-client"

type Client struct {
	outbound.Adapter
	ctx      context.Context
	logger   log.ContextLogger
	profile  Profile
	tunnel   wireguard.Device
	resolver *net.Resolver
}

func RegisterClient(registry *outbound.Registry) {
	outbound.Register(registry, ClientType, NewClient)
}

func NewClient(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, profile Profile) (adapter.Outbound, error) {
	if profile.HTTPVersion != 0 && profile.HTTPVersion != 2 && profile.HTTPVersion != 3 {
		return nil, errors.New("invalid MASQUE HTTP version")
	}
	validMTU := profile.MTU == MTU || (profile.HTTPVersion == 2 && profile.MTU >= minH2MTU && profile.MTU <= H2MTU)
	if profile.Server == "" || profile.ServerPort == 0 || profile.Username == "" ||
		profile.Password == "" || profile.Path != Path || !validMTU {
		return nil, errors.New("invalid MASQUE profile")
	}
	return &Client{
		Adapter: outbound.NewAdapter(ClientType, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx:     ctx, logger: logger, profile: profile,
	}, nil
}

func (c *Client) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	configuration, err := json.Marshal(c.profile.TLS)
	if err != nil {
		return err
	}
	var tlsOptions option.OutboundTLSOptions
	if err := J.Unmarshal(configuration, &tlsOptions); err != nil {
		return err
	}
	if !tlsOptions.Enabled || tlsOptions.Insecure {
		return errors.New("MASQUE requires TLS certificate verification")
	}
	tlsConfig, err := tls.NewClient(c.ctx, c.logger, c.profile.Server, tlsOptions)
	if err != nil {
		return err
	}
	standardTLS, err := tlsConfig.STDConfig()
	if err != nil {
		return err
	}
	standardTLS = standardTLS.Clone()
	standardTLS.MinVersion = stdtls.VersionTLS13

	ctx, cancel := context.WithTimeout(c.ctx, 15*time.Second)
	defer cancel()
	server := net.JoinHostPort(c.profile.Server, strconv.Itoa(int(c.profile.ServerPort)))
	if c.profile.HTTPVersion == 2 {
		standardTLS.NextProtos = []string{"h2"}
		tunnel, local, err := dialH2(ctx, c.ctx, standardTLS, server, c.profile)
		if err != nil {
			return err
		}
		scope.Add(tunnel.Close)
		return c.startDevice(scope, tunnel, local)
	}
	standardTLS.NextProtos = []string{http3.NextProtoH3}
	remote, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return err
	}
	listen := net.ListenConfig{}
	if c.profile.UDPPadding1510 {
		listen.Control = control.EnableUDPFragment()
	}
	socket, err := listen.ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		return err
	}
	scope.Add(socket.Close)
	if c.profile.UDPPadding1510 {
		socket = FrameConn{PacketConn: socket}
	}
	transport := &quic.Transport{Conn: socket}
	scope.Add(transport.Close)
	qc, err := transport.Dial(ctx, remote, standardTLS, &quic.Config{
		EnableDatagrams: true, InitialPacketSize: 1280, DisablePathMTUDiscovery: c.profile.UDPPadding1510,
		KeepAlivePeriod: 20 * time.Second,
	})
	if err != nil {
		return err
	}
	scope.Add(func() error { return qc.CloseWithError(0, "") })
	h3 := &http3.Transport{EnableDatagrams: true}
	scope.Add(h3.Close)
	tunnelContext, cancelTunnel := context.WithCancel(c.ctx)
	stopTimeout := context.AfterFunc(ctx, cancelTunnel)
	defer stopTimeout()
	scope.Add(func() error { cancelTunnel(); return nil })
	template, err := uritemplate.New((&url.URL{Scheme: "https", Host: server, Path: c.profile.Path}).String())
	if err != nil {
		return err
	}
	request, err := connectip.NewRequest(tunnelContext, template)
	if err != nil {
		return err
	}
	credentials := base64.StdEncoding.EncodeToString([]byte(c.profile.Username + ":" + c.profile.Password))
	request.Header().Set("Proxy-Authorization", "Basic "+credentials)
	tunnel, _, err := connectip.NewClientConn(h3.NewClientConn(qc)).Dial(request)
	if err != nil {
		return err
	}
	scope.Add(tunnel.Close)
	addresses, err := tunnel.ReceiveAddressAssignment(ctx)
	if err != nil {
		return err
	}
	if _, err := tunnel.Routes(ctx); err != nil {
		return err
	}
	var local netip.Prefix
	for _, address := range addresses {
		if !address.Rejected() && address.IPPrefix.Addr().Is4() {
			local = address.IPPrefix
			break
		}
	}
	if !local.IsValid() {
		return errors.New("MASQUE server did not assign an IPv4 address")
	}
	return c.startDevice(scope, tunnel, local)
}

func (c *Client) startDevice(scope *adapter.Scope, tunnel packetStream, local netip.Prefix) error {
	var err error
	c.tunnel, err = wireguard.NewDevice(wireguard.DeviceOptions{
		Context: c.ctx, Logger: c.logger, MTU: uint32(c.profile.MTU), Address: []netip.Prefix{local},
	})
	if err != nil {
		return err
	}
	scope.Add(c.tunnel.Close)
	if err := c.tunnel.Start(); err != nil {
		return err
	}
	c.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return c.tunnel.DialContext(ctx, network, M.ParseSocksaddr("1.1.1.1:53"))
	}}
	go c.copyServerPackets(tunnel)
	go c.copyClientPackets(tunnel)
	return nil
}

func (c *Client) copyServerPackets(tunnel packetStream) {
	defer c.tunnel.Close()
	packet := make([]byte, c.profile.MTU+1)
	packets := make([][]byte, 1)
	for {
		n, err := tunnel.ReadPacket(packet[:])
		if err != nil {
			return
		}
		if n <= c.profile.MTU {
			packets[0] = packet[:n]
			if _, err := c.tunnel.Write(packets, 0); err != nil {
				return
			}
		}
	}
}

func (c *Client) copyClientPackets(tunnel packetStream) {
	defer tunnel.Close()
	var packet [65535]byte
	sizes := []int{0}
	for {
		if _, err := c.tunnel.Read([][]byte{packet[:]}, sizes, 0); err != nil {
			return
		}
		if _, err := tunnel.WritePacket(packet[:sizes[0]]); err != nil {
			return
		}
	}
}

func (c *Client) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.IsFqdn() {
		return c.tunnel.DialContext(ctx, network, destination)
	}
	addresses, err := c.resolver.LookupNetIP(ctx, "ip4", destination.Fqdn)
	if err != nil {
		return nil, err
	}
	return N.DialSerial(ctx, c.tunnel, network, destination, addresses)
}

func (c *Client) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, _, err := c.ListenPacketWithDestination(ctx, destination)
	return conn, err
}

func (c *Client) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if !destination.IsFqdn() {
		conn, err := c.tunnel.ListenPacket(ctx, destination)
		return conn, destination.Addr, err
	}
	addresses, err := c.resolver.LookupNetIP(ctx, "ip4", destination.Fqdn)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return N.ListenSerial(ctx, c.tunnel, destination, addresses)
}
