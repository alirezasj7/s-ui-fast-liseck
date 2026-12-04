package fastliseck

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

const Type = "fast-liseck"
const MTU = 1280
const MaxDevices = 4
const DefaultPaddingSize = compactFrameSize

// The primary pool and derivation keep the profiles issued before device slots.
var devicePools = [MaxDevices]uint32{0x0a400000, 0x0a800000, 0x0ac00000, 0x64400000}

type Options struct {
	Port          uint16 `json:"listen_port"`
	PublicHost    string `json:"public_host,omitempty"`
	PublicPort    uint16 `json:"public_port,omitempty"`
	RedundantSend bool   `json:"redundant_send,omitempty"`
	KernelRouting *bool  `json:"kernel_routing,omitempty"`
	PrivateKey    string `json:"private_key"`
	Users         []Peer `json:"users,omitempty"`
}

type Peer struct {
	Name      string     `json:"name"`
	Address   netip.Addr `json:"address"`
	PublicKey string     `json:"public_key"`
}

func ParseKey(encoded string) ([]byte, error) {
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) != 32 {
		return nil, errors.New("invalid WireGuard key")
	}
	return data, nil
}

func peerIdentity(serverKey string, id uint) (*ecdh.PrivateKey, netip.Addr, error) {
	return deviceIdentity(serverKey, id, 1)
}

func deviceIdentity(serverKey string, id uint, slot uint8) (*ecdh.PrivateKey, netip.Addr, error) {
	secret, err := ParseKey(serverKey)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	// The panel allocates persistent, monotonically increasing client IDs.
	// 10.64.0.0/10 reserves the first two addresses for the network and server.
	if id == 0 || uint64(id) >= (1<<22)-2 {
		return nil, netip.Addr{}, errors.New("client ID is outside the WireGuard address pool")
	}
	if slot < 1 || slot > MaxDevices {
		return nil, netip.Addr{}, errors.New("invalid WireGuard device number")
	}
	var ipv4 [4]byte
	binary.BigEndian.PutUint32(ipv4[:], devicePools[slot-1]+uint32(id)+1)
	address := netip.AddrFrom4(ipv4)
	var identity [8]byte
	binary.BigEndian.PutUint64(identity[:], uint64(id))
	digest := hmac.New(sha256.New, secret)
	digest.Write([]byte("s-ui-fast-liseck/peer-key/v1:"))
	digest.Write(identity[:])
	if slot > 1 {
		digest.Write([]byte{slot})
	}
	key, err := ecdh.X25519().NewPrivateKey(digest.Sum(nil))
	return key, address, err
}

func (o Options) Peer(id uint, name string) (Peer, error) {
	return o.DevicePeer(id, name, 1)
}

func (o Options) DevicePeer(id uint, name string, slot uint8) (Peer, error) {
	key, address, err := deviceIdentity(o.PrivateKey, id, slot)
	if err != nil {
		return Peer{}, err
	}
	return Peer{Name: name, Address: address, PublicKey: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())}, nil
}

func (o Options) Profile(id uint) ([]byte, error) {
	return o.DeviceProfile(id, 1, DefaultPaddingSize)
}

func ValidPaddingSize(size int) bool {
	return size == compactFrameSize || size == frameSize
}

func (o Options) DeviceProfile(id uint, slot uint8, padding int) ([]byte, error) {
	if !ValidPaddingSize(padding) {
		return nil, errors.New("invalid Fast Liseck UDP padding size")
	}
	key, address, err := deviceIdentity(o.PrivateKey, id, slot)
	if err != nil {
		return nil, err
	}
	serverBytes, err := ParseKey(o.PrivateKey)
	if err != nil {
		return nil, err
	}
	serverKey, err := ecdh.X25519().NewPrivateKey(serverBytes)
	if err != nil {
		return nil, err
	}
	port := o.PublicPort
	if port == 0 {
		port = o.Port
	}
	// Android reads the marker case-insensitively. Older Throne Lite versions
	// ignore the lowercase marker and use legacy framing as their default.
	header := fmt.Sprintf("# fastliseckframesize = %d\n", padding)
	if padding == compactFrameSize {
		header = fmt.Sprintf("# FastLiseckFrameSize = %d\n", padding)
	}
	return fmt.Appendf(nil, "%s[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = 1.1.1.1, 8.8.8.8\nMTU = %d\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
		header, base64.StdEncoding.EncodeToString(key.Bytes()), address, MTU,
		base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()), net.JoinHostPort(o.PublicHost, strconv.Itoa(int(port)))), nil
}
