package service

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strings"

	"github.com/alireza0/s-ui/core/protocol/fastliseck"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/util"
	"gorm.io/gorm"
)

func prepareFastLiseck(tx *gorm.DB, in *model.Inbound, hostname string) error {
	var options fastliseck.Options
	if err := json.Unmarshal(in.Options, &options); err != nil {
		return err
	}
	options.PrivateKey = ""
	options.Users = nil
	if in.Id != 0 {
		var stored model.Inbound
		if err := tx.First(&stored, in.Id).Error; err != nil {
			return err
		}
		if stored.Type == fastliseck.Type {
			var current fastliseck.Options
			if err := json.Unmarshal(stored.Options, &current); err != nil {
				return err
			}
			options.PrivateKey = current.PrivateKey
			if options.KernelRouting == nil {
				options.KernelRouting = current.KernelRouting
			}
		}
	}
	if options.PrivateKey == "" {
		if options.KernelRouting == nil {
			useKernel := false
			options.KernelRouting = &useKernel
		}
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		options.PrivateKey = base64.StdEncoding.EncodeToString(key.Bytes())
	}
	if options.Port == 0 {
		return errors.New("Fast Liseck requires a UDP port")
	}
	host := strings.TrimSpace(options.PublicHost)
	if host == "" {
		host = util.NormalizeHost(hostname)
	}
	if net.ParseIP(host) == nil {
		for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
				strings.ContainsFunc(label, func(r rune) bool {
					return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
				}) {
				return errors.New("enter a valid Fast Liseck public IP or hostname")
			}
		}
		if len(host) > 253 {
			return errors.New("invalid Fast Liseck public hostname")
		}
	}
	options.PublicHost = host
	in.TlsId = 0
	in.Addrs = json.RawMessage("null")
	in.OutJson = json.RawMessage("null")
	var err error
	in.Options, err = json.Marshal(options)
	return err
}

func fastLiseckUsers(db *gorm.DB, condition string, args []any, inbound map[string]interface{}) ([]json.RawMessage, error) {
	var clients []model.Client
	if err := db.Model(&model.Client{}).Select("id", "name", "fast_liseck_devices").Where("enable = ?", true).Where(condition, args...).Find(&clients).Error; err != nil {
		return nil, err
	}
	key, _ := inbound["private_key"].(string)
	options := fastliseck.Options{PrivateKey: key}
	users := make([]json.RawMessage, 0, len(clients))
	for _, client := range clients {
		for slot := uint8(1); slot <= max(1, client.FastLiseckDevices); slot++ {
			peer, err := options.DevicePeer(client.Id, client.Name, slot)
			if err != nil {
				return nil, err
			}
			data, err := json.Marshal(peer)
			if err != nil {
				return nil, err
			}
			users = append(users, data)
		}
	}
	return users, nil
}

func (s *InboundService) FastLiseckProfile(clientID, inboundID uint) ([]byte, error) {
	return s.FastLiseckDeviceProfile(clientID, inboundID, 1, fastliseck.DefaultPaddingSize)
}

func (s *InboundService) FastLiseckDeviceProfile(clientID, inboundID uint, slot uint8, padding int) ([]byte, error) {
	db := database.GetDB()
	var client model.Client
	if err := db.Where("id = ? AND enable = ? AND (expiry = 0 OR expiry > unixepoch())", clientID, true).First(&client).Error; err != nil {
		return nil, err
	}
	if slot < 1 || slot > max(1, client.FastLiseckDevices) {
		return nil, gorm.ErrRecordNotFound
	}
	var selected []uint
	if err := json.Unmarshal(client.Inbounds, &selected); err != nil {
		return nil, err
	}
	for _, id := range selected {
		if id != inboundID {
			continue
		}
		var in model.Inbound
		if err := db.Where("id = ? AND enable = ? AND type = ?", inboundID, true, fastliseck.Type).First(&in).Error; err != nil {
			return nil, err
		}
		var options fastliseck.Options
		if err := json.Unmarshal(in.Options, &options); err != nil {
			return nil, err
		}
		return options.DeviceProfile(clientID, slot, padding)
	}
	return nil, gorm.ErrRecordNotFound
}
