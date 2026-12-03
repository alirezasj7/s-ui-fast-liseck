package fastliseck

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/wireguard"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
)

type Inbound struct {
	inbound.Adapter
	ctx     context.Context
	router  adapter.Router
	logger  log.ContextLogger
	options Options
	key     []byte
	mu      sync.Mutex
	device  *device.Device
	peers   map[string]netip.Addr
	names   atomic.Pointer[map[netip.Addr]string]
}

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[Options](registry, Type, NewInbound)
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Inbound, error) {
	key, err := ParseKey(options.PrivateKey)
	if err != nil {
		return nil, err
	}
	if options.Port == 0 {
		return nil, errors.New("Fast Liseck requires a UDP listen port")
	}
	return &Inbound{Adapter: inbound.NewAdapter(Type, tag), ctx: ctx, router: router, logger: logger, options: options, key: key}, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	network := service.FromContext[adapter.NetworkManager](h.ctx)
	stack, err := wireguard.NewDevice(wireguard.DeviceOptions{
		Context: h.ctx, Logger: h.logger, Handler: h, MTU: MTU,
		Address:    []netip.Prefix{netip.MustParsePrefix("10.64.0.1/32")},
		UDPTimeout: C.UDPTimeout, ICMPTimeout: C.ICMPTimeout, InterfaceFinder: network.InterfaceFinder(),
	})
	if err != nil {
		return err
	}
	if err = stack.Start(); err != nil {
		stack.Close()
		return err
	}
	d := device.NewDevice(h.ctx, stack, &framedBind{conn.NewStdNetBind(nil)}, &device.Logger{
		Verbosef: func(format string, args ...any) { h.logger.Debug(fmt.Sprintf(format, args...)) },
		Errorf:   func(format string, args ...any) { h.logger.Error(fmt.Sprintf(format, args...)) },
	}, 0)
	stack.SetDevice(d)
	scope.Add(func() error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.device = nil
		d.Close()
		return nil
	})
	h.device = d
	if err = d.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=%d\n", h.key, h.options.Port)); err != nil {
		return fmt.Errorf("configure Fast Liseck WireGuard: %w", err)
	}
	if err = h.UpdateUsers(h.options.Users); err != nil {
		return err
	}
	return d.Up()
}

func (h *Inbound) UpdateUsers(users []Peer) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.device == nil {
		return net.ErrClosed
	}
	names := make(map[netip.Addr]string, len(users))
	peers := make(map[string]netip.Addr, len(users))
	var update strings.Builder
	for _, peer := range users {
		key, err := ParseKey(peer.PublicKey)
		if err != nil || !peer.Address.Is4() || peer.Name == "" {
			return errors.New("invalid Fast Liseck peer")
		}
		keyHex := hex.EncodeToString(key)
		if _, found := peers[keyHex]; found {
			return errors.New("duplicate Fast Liseck peer key")
		}
		if _, found := names[peer.Address]; found {
			return errors.New("duplicate Fast Liseck peer address")
		}
		peers[keyHex] = peer.Address
		names[peer.Address] = peer.Name
	}
	for key, oldAddress := range h.peers {
		if peers[key] != oldAddress {
			fmt.Fprintf(&update, "public_key=%s\nremove=true\n", key)
		}
	}
	for key, address := range peers {
		if h.peers[key] != address {
			fmt.Fprintf(&update, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\n", key, address)
		}
	}
	if update.Len() > 0 {
		if err := h.device.IpcSet(update.String()); err != nil {
			return fmt.Errorf("update Fast Liseck peers: %w", err)
		}
	}
	h.peers = peers
	h.names.Store(&names)
	return nil
}

func (h *Inbound) metadata(source, destination M.Socksaddr) adapter.InboundContext {
	var user string
	if names := h.names.Load(); names != nil {
		user = (*names)[source.Addr]
	}
	return adapter.InboundContext{Inbound: h.Tag(), InboundType: Type, Source: source, Destination: destination, User: user}
}

func allowDestination(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsGlobalUnicast() && !address.IsPrivate() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(address) &&
		!netip.MustParsePrefix("168.63.129.16/32").Contains(address)
}

func (h *Inbound) JudgeFlow(network uint8, source, destination netip.AddrPort, packet []byte) tun.FlowVerdict {
	if !allowDestination(destination.Addr()) {
		return tun.FlowVerdict{Action: tun.ActionReject}
	}
	return adapter.JudgeFlow(h.router, h.Tag(), Type, network, source, destination, packet)
}

func (h *Inbound) NewDNSPacket(payload []byte, source, destination M.Socksaddr, writer N.PacketWriter) {
	metadata := h.metadata(source, destination)
	if metadata.User == "" || !allowDestination(destination.Addr) {
		return
	}
	metadata.Network = N.NetworkUDP
	metadata.Protocol = C.ProtocolDNS
	h.router.HijackDNSPacket(log.ContextWithNewID(h.ctx), payload, writer, metadata)
}

func (h *Inbound) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	metadata := h.metadata(source, destination)
	if metadata.User == "" || !allowDestination(destination.Addr) {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	h.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (h *Inbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	metadata := h.metadata(source, destination)
	if metadata.User == "" || !allowDestination(destination.Addr) {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	h.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}
