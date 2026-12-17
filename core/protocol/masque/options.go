package masque

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"

	"github.com/sagernet/sing-box/option"
)

const Type = "masque"
const Path = "/.well-known/masque/ip/*/*/"

// The inner MTU leaves room for CONNECT-IP and QUIC within a 1280-byte
// QUIC datagram. This inbound assigns IPv4 addresses.
const MTU = 1200

// H2 carries packets over TCP. Accept the full MTU range used by Next1971.
const H2MTU = 1500
const minH2MTU = 1280

type Options struct {
	option.ListenOptions
	option.InboundTLSOptionsContainer
	PublicHost     string `json:"public_host,omitempty"`
	PublicPort     uint16 `json:"public_port,omitempty"`
	HTTPVersion    int    `json:"http_version,omitempty"`
	ServerName     string `json:"server_name,omitempty"`
	UDPPadding1510 bool   `json:"udp_padding_1510,omitempty"`
	Users          []User `json:"users,omitempty"`
	Secret         string `json:"masque_secret,omitempty"`
}

func (o Options) PacketMTU() uint32 {
	if o.HTTPVersion == 2 {
		return H2MTU
	}
	return MTU
}

type User struct {
	ID       uint   `json:"id"`
	Name     string `json:"name"`
	Password string `json:"password"`
}

type Profile struct {
	Server         string         `json:"server"`
	ServerPort     uint16         `json:"server_port"`
	Tag            string         `json:"tag"`
	Path           string         `json:"path"`
	Username       string         `json:"username"`
	Password       string         `json:"password"`
	MTU            int            `json:"mtu"`
	HTTPVersion    int            `json:"http_version,omitempty"`
	TLS            map[string]any `json:"tls"`
	UDPPadding1510 bool           `json:"udp_padding_1510"`
}

func (u User) Username() string {
	return strconv.FormatUint(uint64(u.ID), 10)
}

func (o Options) User(id uint, name string) (User, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(o.Secret)
	if err != nil || len(key) != 32 || id == 0 || name == "" {
		return User{}, errors.New("invalid MASQUE account or inbound key")
	}
	hash := hmac.New(sha256.New, key)
	hash.Write(strconv.AppendUint(nil, uint64(id), 10))
	return User{ID: id, Name: name, Password: base64.RawURLEncoding.EncodeToString(hash.Sum(nil))}, nil
}
