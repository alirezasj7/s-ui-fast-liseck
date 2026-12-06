// Package shadowaead2022 contains the server implementation from
// github.com/sagernet/sing-shadowsocks v0.2.9, with a per-service UDP padding
// target. The upstream license is included in this directory.
package shadowaead2022

import (
	"crypto/cipher"

	upstream "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
)

const (
	HeaderTypeClient              = upstream.HeaderTypeClient
	HeaderTypeServer              = upstream.HeaderTypeServer
	MaxPaddingLength              = upstream.MaxPaddingLength
	PacketNonceSize               = upstream.PacketNonceSize
	MaxPacketSize                 = upstream.MaxPacketSize
	RequestHeaderFixedChunkLength = upstream.RequestHeaderFixedChunkLength
	PacketMinimalHeaderSize       = upstream.PacketMinimalHeaderSize
)

var (
	ErrMissingPSK        = upstream.ErrMissingPSK
	ErrBadHeaderType     = upstream.ErrBadHeaderType
	ErrBadTimestamp      = upstream.ErrBadTimestamp
	ErrSaltNotUnique     = upstream.ErrSaltNotUnique
	ErrPacketIdNotUnique = upstream.ErrPacketIdNotUnique
	ErrPacketTooShort    = upstream.ErrPacketTooShort
	Key                  = upstream.Key
	SessionKey           = upstream.SessionKey
	Blake3KeyedHash      = upstream.Blake3KeyedHash
)

func aeadCipher(block func([]byte) (cipher.Block, error), aead func(cipher.Block) (cipher.AEAD, error)) func([]byte) (cipher.AEAD, error) {
	return func(key []byte) (cipher.AEAD, error) {
		b, err := block(key)
		if err != nil {
			return nil, err
		}
		return aead(b)
	}
}
