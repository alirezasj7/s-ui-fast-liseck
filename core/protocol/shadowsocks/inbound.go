package shadowsocks

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/alireza0/s-ui/core/protocol/shadowsocks/internal/shadowaead2022"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/mux"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	upstream "github.com/sagernet/sing-box/protocol/shadowsocks"
	ss "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

const (
	legacyUDPPayloadSize = 1510
	maxUDPPayloadSize    = 65507 // IPv4 maximum with a 20-byte IP header
)

type Options struct {
	option.ShadowsocksInboundOptions
	UDPPaddingSize *int `json:"udp_padding_size,omitempty"`
	UDPPadding1510 bool `json:"udp_padding_1510,omitempty"`
}

func (o Options) udpPaddingSize() int {
	if o.UDPPaddingSize != nil {
		return *o.UDPPaddingSize
	}
	if o.UDPPadding1510 {
		return legacyUDPPayloadSize
	}
	return 0
}

func (o Options) Validate() error {
	paddingSize := o.udpPaddingSize()
	if paddingSize < 0 || paddingSize > maxUDPPayloadSize {
		return fmt.Errorf("udp_padding_size must be between 0 and %d", maxUDPPayloadSize)
	}
	if paddingSize > 0 && !common.Contains(shadowaead_2022.List, o.Method) {
		return fmt.Errorf("UDP padding requires a Shadowsocks 2022 method")
	}
	if paddingSize > 0 && len(o.Destinations) > 0 {
		return fmt.Errorf("UDP padding requires a Shadowsocks server inbound without relay destinations")
	}
	if o.Method == "2022-blake3-chacha20-poly1305" && (o.Managed || len(o.Users) > 0) {
		return fmt.Errorf("Shadowsocks 2022 ChaCha20 uses a single inbound password")
	}
	return nil
}

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register(registry, C.TypeShadowsocks, newInbound)
}

// With padding disabled, the normal sing-box inbound is used directly.
func newInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Inbound, error) {
	if err := options.Validate(); err != nil {
		return nil, err
	}
	paddingSize := options.udpPaddingSize()
	if paddingSize == 0 {
		return upstream.NewInbound(ctx, router, logger, tag, options.ShadowsocksInboundOptions)
	}
	if options.Managed && len(options.Users) > 0 {
		return nil, fmt.Errorf("users are not supported in managed Shadowsocks servers")
	}

	h := &paddedInbound{
		Adapter: inbound.NewAdapter(C.TypeShadowsocks, tag),
		ctx:     ctx,
		logger:  logger,
		multi:   options.Managed || len(options.Users) > 0,
	}
	var err error
	h.router, err = mux.NewRouterWithOptions(uot.NewRouter(router, logger), logger, common.PtrValueOrDefault(options.Multiplex))
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(options.UDPTimeout)
	if timeout == 0 {
		timeout = C.UDPTimeout
	}
	// This control applies only when the listener creates its UDP socket.
	options.UDPFragment = new(true)
	h.listener = listener.New(listener.Options{
		Context:                  ctx,
		Logger:                   logger,
		Network:                  options.Network.Build(),
		Listen:                   options.ListenOptions,
		ConnectionHandler:        h,
		PacketHandler:            h,
		ThreadUnsafePacketWriter: true,
	})

	handler := adapter.NewLegacyUpstreamHandler(adapter.InboundContext{}, h.routeConnection, h.routePacketConnection, h)
	if !h.multi {
		service, err := shadowaead2022.NewServiceWithPassword(options.Method, options.Password, int64(timeout.Seconds()), handler, ntp.TimeFuncFromContext(ctx))
		if err != nil {
			return nil, err
		}
		service.SetUDPPayloadSize(paddingSize)
		h.service = service
		return h, nil
	}
	service, err := shadowaead2022.NewMultiServiceWithPassword[shadowsocksUser](options.Method, options.Password, int64(timeout.Seconds()), handler, ntp.TimeFuncFromContext(ctx))
	if err != nil {
		return nil, err
	}
	service.SetUDPPayloadSize(paddingSize)
	h.service = service
	multi := &paddedMultiInbound{paddedInbound: h, service: service}
	if len(options.Users) > 0 {
		err = multi.UpdateUsers(
			common.Map(options.Users, func(user option.ShadowsocksUser) string { return user.Name }),
			common.Map(options.Users, func(user option.ShadowsocksUser) string { return user.Password }),
		)
		if err != nil {
			return nil, err
		}
	}
	return multi, nil
}

var (
	_ adapter.TCPInjectableInbound = (*paddedInbound)(nil)
	_ adapter.ManagedSSMServer     = (*paddedMultiInbound)(nil)
)

type paddedInbound struct {
	inbound.Adapter
	ctx      context.Context
	router   adapter.ConnectionRouterEx
	logger   log.ContextLogger
	listener *listener.Listener
	service  ss.Service
	multi    bool
	tracker  adapter.SSMTracker
}

type shadowsocksUser struct {
	index int
	name  string
}

type paddedMultiInbound struct {
	*paddedInbound
	service *shadowaead2022.MultiService[shadowsocksUser]
}

func (h *paddedMultiInbound) SetTracker(tracker adapter.SSMTracker) {
	h.tracker = tracker
}

func (h *paddedMultiInbound) UpdateUsers(users, passwords []string) error {
	return h.service.UpdateUsersWithPasswords(common.MapIndexed(users, func(index int, name string) shadowsocksUser {
		return shadowsocksUser{index: index, name: name}
	}), passwords)
}

func (h *paddedInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if err := h.listener.Start(); err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	return nil
}

func (h *paddedInbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	err := h.service.NewConnection(ctx, conn, adapter.UpstreamMetadata(metadata))
	N.CloseOnHandshakeFailure(conn, onClose, err)
	if err != nil {
		if E.IsClosedOrCanceled(err) {
			h.logger.DebugContext(ctx, "connection closed: ", err)
		} else {
			h.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", metadata.Source))
		}
	}
}

func (h *paddedInbound) NewPacket(buffer *buf.Buffer, source M.Socksaddr) {
	err := h.service.NewPacket(h.ctx, packetWriter{writer: h.listener.PacketWriter()}, buffer, M.Metadata{Source: source})
	if err != nil {
		h.logger.Error(E.Cause(err, "process packet from ", source))
	}
}

// The Shadowsocks service uses only WritePacket on the listener-side conn.
type packetWriter struct {
	N.PacketConn
	writer N.PacketWriter
}

func (w packetWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return w.writer.WritePacket(buffer, destination)
}

func (h *paddedInbound) NewError(ctx context.Context, err error) {
	upstream.NewError(h.logger, ctx, err)
}

func (h *paddedInbound) prepareMetadata(ctx context.Context, metadata *adapter.InboundContext) (string, error) {
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	if !h.multi {
		return "", nil
	}
	user, ok := auth.UserFromContext[shadowsocksUser](ctx)
	if !ok {
		return "", os.ErrInvalid
	}
	metadata.User = user.name
	metadata.InboundDetour = h.listener.ListenOptions().Detour
	name := user.name
	if name == "" {
		name = strconv.Itoa(user.index)
	}
	return "[" + name + "] ", nil
}

func (h *paddedInbound) routeConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext) error {
	user, err := h.prepareMetadata(ctx, &metadata)
	if err != nil {
		return err
	}
	h.logger.InfoContext(ctx, user, "inbound connection to ", metadata.Destination)
	if h.tracker != nil {
		conn = h.tracker.TrackConnection(conn, metadata)
	}
	return h.router.RouteConnection(ctx, conn, metadata)
}

func (h *paddedInbound) routePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext) error {
	user, err := h.prepareMetadata(ctx, &metadata)
	if err != nil {
		return err
	}
	ctx = log.ContextWithNewID(ctx)
	h.logger.InfoContext(ctx, user, "inbound packet connection from ", metadata.Source)
	h.logger.InfoContext(ctx, user, "inbound packet connection to ", metadata.Destination)
	if h.tracker != nil {
		conn = h.tracker.TrackPacketConnection(conn, metadata)
	}
	return h.router.RoutePacketConnection(ctx, conn, metadata)
}
