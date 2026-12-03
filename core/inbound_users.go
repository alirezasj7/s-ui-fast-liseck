package core

import (
	suiAnytls "github.com/alireza0/s-ui/core/protocol/anytls"
	"github.com/alireza0/s-ui/core/protocol/fastliseck"
	suiHysteria "github.com/alireza0/s-ui/core/protocol/hysteria"
	suiHysteria2 "github.com/alireza0/s-ui/core/protocol/hysteria2"
	suiSnell "github.com/alireza0/s-ui/core/protocol/snell"

	"github.com/alireza0/s-ui/core/usersession"

	"github.com/sagernet/sing-box/option"
)

func (c *Core) UpdateInboundUsers(config []byte) (bool, error) {
	box, err := c.running()
	if err != nil {
		return false, err
	}
	var inboundConfig option.Inbound
	if err = inboundConfig.UnmarshalJSONContext(box.scope.Context(), config); err != nil {
		return false, err
	}
	inb, found := box.inbound.Get(inboundConfig.Tag)
	if !found {
		return false, nil
	}
	switch options := inboundConfig.Options.(type) {
	case *fastliseck.Options:
		if in, ok := inb.(*fastliseck.Inbound); ok {
			return true, in.UpdateUsers(options.Users)
		}
	case *option.HysteriaInboundOptions:
		if in, ok := inb.(*suiHysteria.Inbound); ok {
			return true, in.UpdateUsers(options.Users)
		}
	case *option.Hysteria2InboundOptions:
		if in, ok := inb.(*suiHysteria2.Inbound); ok {
			return true, in.UpdateUsers(options.Users)
		}
	case *option.AnyTLSInboundOptions:
		if in, ok := inb.(*suiAnytls.Inbound); ok {
			return true, in.UpdateUsers(options.Users)
		}
	case *option.SnellInboundOptions:
		if len(options.Users) == 0 {
			return false, nil
		}
		if in, ok := inb.(*suiSnell.Inbound); ok {
			return true, in.UpdateUsers(options.Users)
		}
	}
	return false, nil
}

// CloseInboundUserSessions cuts the sessions of users that are no longer
// enabled on the inbound. Protocols that authenticate once per session keep
// serving a removed user until the session itself is cut, so closing the routed
// connections is not enough for them.
func (c *Core) CloseInboundUserSessions(tag string, keep map[string]struct{}) int {
	box, err := c.running()
	if err != nil {
		return 0
	}
	inb, found := box.inbound.Get(tag)
	if !found {
		return 0
	}
	closer, ok := inb.(usersession.Closer)
	if !ok {
		return 0
	}
	return closer.CloseUserSessions(keep)
}

// KickUserSessions cuts the protocol-level sessions of one user across every
// inbound that has them, for a disconnect asked for from the panel. Unlike a
// removal, nothing is blocked afterwards: the client may connect again.
func (c *Core) KickUserSessions(user string) int {
	box, err := c.running()
	if err != nil {
		return 0
	}
	kicked := 0
	for _, inb := range box.inbound.Inbounds() {
		if closer, ok := inb.(usersession.Closer); ok {
			kicked += closer.KickUserSessions(user)
		}
	}
	return kicked
}
