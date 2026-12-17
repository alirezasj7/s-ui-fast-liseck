package service

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"

	"github.com/alireza0/s-ui/core/protocol/masque"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/util"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"gorm.io/gorm"
)

var ErrMasqueDeviceTLS = errors.New("requires MASQUE HTTP/2 and a matching inline TLS certificate and key")

func prepareMasque(in, previous *model.Inbound, hostname string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(in.Options, &fields); err != nil {
		return err
	}
	var options masque.Options
	if err := json.Unmarshal(in.Options, &options); err != nil {
		return err
	}
	if options.HTTPVersion != 0 && options.HTTPVersion != 2 && options.HTTPVersion != 3 {
		return errors.New("select HTTP/2 or HTTP/3 for MASQUE")
	}
	if options.HTTPVersion == 2 {
		delete(fields, "udp_padding_1510")
	}
	serverName := strings.TrimSpace(options.ServerName)
	if strings.ContainsAny(serverName, "/\\:@?#[] \t\r\n") || (serverName != "" && net.ParseIP(serverName) != nil) {
		return errors.New("enter a hostname without a port for MASQUE SNI")
	}
	var saved masque.Options
	if previous.Type == masque.Type {
		if err := json.Unmarshal(previous.Options, &saved); err != nil {
			return err
		}
	}
	secret := saved.Secret
	if secret == "" {
		var key [32]byte
		rand.Read(key[:])
		secret = base64.RawURLEncoding.EncodeToString(key[:])
	}
	host := util.NormalizeHost(strings.TrimSpace(options.PublicHost))
	if host == "" {
		host = util.NormalizeHost(hostname)
	}
	if host == "" || (net.ParseIP(host) == nil && strings.ContainsAny(host, "/\\:@?#[] \t\r\n")) {
		return errors.New("enter a MASQUE public IP or hostname")
	}
	var automatic bool
	if raw := fields["masque_auto_tls"]; raw != nil {
		if err := json.Unmarshal(raw, &automatic); err != nil {
			return err
		}
	}
	delete(fields, "masque_auto_tls")
	if automatic && options.HTTPVersion == 2 {
		var err error
		host, err = masqueTLSHost(host)
		if err != nil {
			return err
		}
		if serverName != "" {
			serverName, err = masqueTLSHost(serverName)
			if err != nil {
				return err
			}
		}
		identity := serverName
		if identity == "" {
			identity = host
		}
		tls, err := masqueAutomaticTLS(saved.TLS, identity)
		if err != nil {
			return err
		}
		fields["tls"] = tls
		fields["masque_auto_tls"] = json.RawMessage("true")
		in.TlsId, in.Tls = 0, nil
	} else {
		if in.TlsId == 0 || in.Tls == nil {
			return errors.New("select a TLS certificate for the MASQUE inbound")
		}
		var cert struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.Unmarshal(in.Tls.Server, &cert); err != nil {
			return err
		}
		if !cert.Enabled {
			return errors.New("MASQUE requires an enabled TLS certificate")
		}
	}
	fields["server_name"], _ = json.Marshal(serverName)
	fields["masque_secret"], _ = json.Marshal(secret)
	fields["public_host"], _ = json.Marshal(host)
	in.OutJson = json.RawMessage("null")
	var err error
	in.Options, err = json.Marshal(fields)
	return err
}

func masqueUsers(db *gorm.DB, condition string, args []any, inbound map[string]interface{}) ([]json.RawMessage, error) {
	var clients []model.Client
	if err := db.Model(&model.Client{}).Select("id", "name").Where("enable = ?", true).Where(condition, args...).Find(&clients).Error; err != nil {
		return nil, err
	}
	secret, _ := inbound["masque_secret"].(string)
	options := masque.Options{Secret: secret}
	users := make([]json.RawMessage, 0, len(clients))
	for _, client := range clients {
		user, err := options.User(client.Id, client.Name)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(user)
		if err != nil {
			return nil, err
		}
		users = append(users, raw)
	}
	return users, nil
}

func (s *InboundService) MasqueProfile(clientID, inboundID uint) ([]byte, error) {
	return s.masqueProfile(clientID, inboundID, false)
}

func (s *InboundService) MasqueDeviceProfile(clientID, inboundID uint) ([]byte, error) {
	return s.masqueProfile(clientID, inboundID, true)
}

func (s *InboundService) masqueProfile(clientID, inboundID uint, device bool) ([]byte, error) {
	db := database.GetDB()
	var client model.Client
	if err := db.Where("id = ? AND enable = ? AND (expiry = 0 OR expiry > unixepoch())", clientID, true).First(&client).Error; err != nil {
		return nil, err
	}
	var assigned []uint
	if err := json.Unmarshal(client.Inbounds, &assigned); err != nil {
		return nil, err
	}
	if !slices.Contains(assigned, inboundID) {
		return nil, gorm.ErrRecordNotFound
	}
	var in model.Inbound
	if err := db.Preload("Tls").Where("id = ? AND enable = ? AND type = ?", inboundID, true, masque.Type).First(&in).Error; err != nil {
		return nil, err
	}
	var options masque.Options
	if err := json.Unmarshal(in.Options, &options); err != nil {
		return nil, err
	}
	user, err := options.User(client.Id, client.Name)
	if err != nil {
		return nil, err
	}
	port := options.PublicPort
	if port == 0 {
		port = options.ListenPort
	}
	tls := map[string]any{"enabled": true, "server_name": options.PublicHost}
	inboundTLS := options.TLS
	if options.TLS != nil && in.TlsId == 0 {
		tls["certificate"] = strings.Join(options.TLS.Certificate, "\n")
	} else if in.Tls != nil {
		var clientTLS map[string]any
		if err := json.Unmarshal(in.Tls.Client, &clientTLS); err != nil {
			return nil, err
		}
		for _, field := range []string{"server_name", "certificate", "certificate_public_key_sha256"} {
			if value := clientTLS[field]; value != nil && value != "" {
				tls[field] = value
			}
		}
	}
	if options.ServerName != "" {
		tls["server_name"] = options.ServerName
	}
	profile := masque.Profile{
		Server: options.PublicHost, ServerPort: port, Tag: in.Tag, Path: masque.Path,
		Username: user.Username(), Password: user.Password, MTU: masque.MTU, TLS: tls,
		HTTPVersion: options.HTTPVersion, UDPPadding1510: options.HTTPVersion != 2 && options.UDPPadding1510,
	}
	if !device {
		return json.MarshalIndent(profile, "", "  ")
	}
	if in.TlsId != 0 {
		inboundTLS = new(option.InboundTLSOptions)
		if in.Tls == nil || sjson.Unmarshal(in.Tls.Server, inboundTLS) != nil {
			return nil, ErrMasqueDeviceTLS
		}
	}
	if inboundTLS == nil || profile.HTTPVersion != 2 || !inboundTLS.Enabled || inboundTLS.ClientAuthentication != 0 {
		return nil, ErrMasqueDeviceTLS
	}
	bundle, err := masque.DeviceBundle(profile, strings.Join(inboundTLS.Certificate, "\n"), strings.Join(inboundTLS.Key, "\n"))
	if err != nil {
		return nil, ErrMasqueDeviceTLS
	}
	return bundle, nil
}
