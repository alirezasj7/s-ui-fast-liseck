package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alireza0/s-ui/core/protocol/masque"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

const (
	masqueWorkerKey          = "masqueWorker"
	MasqueWorkerProfilePath  = "masque-worker/profile"
	MasqueWorkerOriginHeader = "X-SUI-Masque-Worker"
)

var (
	masqueWorkerDeployMutex     sync.Mutex
	cloudflareAccountPattern    = regexp.MustCompile(`^[a-f0-9]{32}$`)
	dnsLabelPattern             = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	errWorkerProfileUnavailable = errors.New("MASQUE profile unavailable")
)

type MasqueWorkerSettings struct {
	AccountID       string `json:"accountId"`
	PanelURL        string `json:"panelUrl"`
	URL             string `json:"url"`
	Name            string `json:"name"`
	SpectrumInbound uint   `json:"spectrumInbound"`
	SpectrumHost    string `json:"spectrumHost"`
	SpectrumPort    uint16 `json:"spectrumPort"`
}

type MasqueWorkerDeployment struct {
	MasqueWorkerSettings
	APIToken string `json:"apiToken"`
}

type masqueWorkerConfig struct {
	MasqueWorkerSettings
	Key            []byte `json:"key"`
	SpectrumOrigin string `json:"spectrumOrigin,omitempty"`
}

type masqueWorkerTicket struct {
	Client        uint  `json:"c"`
	Inbound       uint  `json:"i"`
	ClientCreated int64 `json:"n"`
	Expires       int64 `json:"e"`
}

type MasqueWorkerService struct{}

func loadMasqueWorker() (masqueWorkerConfig, error) {
	var config masqueWorkerConfig
	row, err := (&SettingService{}).getSetting(masqueWorkerKey)
	if database.IsNotFound(err) {
		return config, nil
	}
	if err != nil {
		return config, err
	}
	err = json.Unmarshal([]byte(row.Value), &config)
	return config, err
}

func (MasqueWorkerService) Settings() (MasqueWorkerSettings, error) {
	config, err := loadMasqueWorker()
	return config.MasqueWorkerSettings, err
}

func (MasqueWorkerService) Deploy(ctx context.Context, req MasqueWorkerDeployment) (MasqueWorkerSettings, error) {
	client := &http.Client{
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return deployMasqueWorker(ctx, req, cloudflareWorkersAPI, func(ctx context.Context, profileURL string) error {
		return checkMasqueWorkerOrigin(ctx, client, profileURL)
	})
}

func deployMasqueWorker(ctx context.Context, req MasqueWorkerDeployment, cloudflareURL string, verifyOrigin func(context.Context, string) error) (MasqueWorkerSettings, error) {
	masqueWorkerDeployMutex.Lock()
	defer masqueWorkerDeployMutex.Unlock()
	empty := MasqueWorkerSettings{}
	account := strings.TrimSpace(strings.ToLower(req.AccountID))
	token := strings.TrimSpace(req.APIToken)
	if !cloudflareAccountPattern.MatchString(account) || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return empty, errors.New("enter a Cloudflare Account ID and Workers Scripts Write API token")
	}
	panel, err := url.Parse(strings.TrimSpace(req.PanelURL))
	if err != nil || panel.Scheme != "https" || !isWorkerDNSName(panel.Hostname()) || panel.User != nil || panel.RawQuery != "" ||
		panel.ForceQuery || panel.Fragment != "" {
		return empty, errors.New("enter a public HTTPS hostname for the panel, including its web path")
	}
	panelURL := strings.TrimRight(panel.String(), "/") + "/"
	if verifyOrigin != nil {
		if err := verifyOrigin(ctx, panelURL+MasqueWorkerProfilePath); err != nil {
			return empty, err
		}
	}
	config, err := loadMasqueWorker()
	if err != nil {
		return empty, err
	}
	settings := &SettingService{}
	if config.AccountID != account || len(config.Key) != 32 {
		secret, err := settings.GetSecret()
		if err != nil {
			return empty, err
		}
		// A stable, per-installation name makes a failed deployment safe to retry.
		config.Name = "s-ui-masque-" + hex.EncodeToString(workerMAC(secret, "worker-name:"+account)[:8])
		config.Key = make([]byte, 32)
		rand.Read(config.Key)
	}
	config.AccountID = account
	config.PanelURL = panelURL
	config.SpectrumInbound, config.SpectrumHost, config.SpectrumPort = 0, "", 0
	config.SpectrumOrigin = ""
	if req.SpectrumInbound != 0 {
		host := strings.ToLower(strings.TrimSpace(req.SpectrumHost))
		if !isWorkerDNSName(host) || strings.HasSuffix(host, ".workers.dev") || req.SpectrumPort == 0 {
			return empty, errors.New("enter a Spectrum hostname and TCP edge port")
		}
		var inbound model.Inbound
		err := database.GetDB().Where("id = ? AND enable = ? AND type = ?", req.SpectrumInbound, true, masque.Type).First(&inbound).Error
		if err != nil {
			return empty, errors.New("select an enabled MASQUE HTTP/2 inbound for Spectrum")
		}
		var options masque.Options
		if err := json.Unmarshal(inbound.Options, &options); err != nil {
			return empty, err
		}
		if options.HTTPVersion != 2 || options.PublicHost == host {
			return empty, errors.New("Spectrum needs an HTTP/2 inbound and a separate public MASQUE origin")
		}
		port := options.PublicPort
		if port == 0 {
			port = options.ListenPort
		}
		ip := net.ParseIP(options.PublicHost)
		if port == 0 || (ip == nil && !isWorkerDNSName(options.PublicHost)) ||
			(ip != nil && (!ip.IsGlobalUnicast() || ip.IsPrivate())) {
			return empty, errors.New("the MASQUE inbound needs a public IP or DNS-only hostname and public TCP port")
		}
		config.SpectrumInbound, config.SpectrumHost, config.SpectrumPort = req.SpectrumInbound, host, req.SpectrumPort
		config.SpectrumOrigin = net.JoinHostPort(options.PublicHost, strconv.Itoa(int(port)))
	}
	config.URL, err = uploadMasqueWorker(ctx, cloudflareURL, token, config)
	if err != nil {
		return empty, err
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return empty, err
	}
	if err := settings.saveSetting(masqueWorkerKey, string(raw)); err != nil {
		return empty, err
	}
	return config.MasqueWorkerSettings, nil
}

func checkMasqueWorkerOrigin(ctx context.Context, client *http.Client, profileURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, profileURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("could not connect to the panel origin over HTTPS; check the hostname, port and TLS certificate")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || resp.Header.Get(MasqueWorkerOriginHeader) != "1" {
		return errors.New("the HTTPS origin did not reach the MASQUE profile route; check the panel web path and reverse proxy")
	}
	return nil
}

func isWorkerDNSName(host string) bool {
	if !strings.Contains(host, ".") || len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(host), ".") {
		if !dnsLabelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func workerMAC(key []byte, message string) []byte {
	hash := hmac.New(sha256.New, key)
	hash.Write([]byte(message))
	return hash.Sum(nil)
}

func (c masqueWorkerConfig) originKey() string {
	return base64.RawURLEncoding.EncodeToString(workerMAC(c.Key, "worker-origin"))
}

func (MasqueWorkerService) Link(clientID, inboundID uint, days int) (string, error) {
	if days < 1 || days > 30 {
		return "", errors.New("MASQUE Worker link validity must be between 1 and 30 days")
	}
	config, err := loadMasqueWorker()
	if err != nil {
		return "", err
	}
	if config.URL == "" || len(config.Key) != 32 {
		return "", errors.New("deploy the MASQUE Worker in Settings first")
	}
	client, err := loadMasqueClient(clientID)
	if err != nil || workerQuotaReached(client) {
		return "", errWorkerProfileUnavailable
	}
	profile, err := masqueProfileForClient(client, inboundID)
	if err != nil {
		return "", errWorkerProfileUnavailable
	}
	if err := config.applySpectrum(profile, inboundID); err != nil {
		return "", err
	}
	expires := time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix()
	if client.Expiry > 0 && client.Expiry < expires {
		expires = client.Expiry
	}
	raw, err := json.Marshal(masqueWorkerTicket{Client: clientID, Inbound: inboundID, ClientCreated: client.CreatedAt, Expires: expires})
	if err != nil {
		return "", err
	}
	encode := base64.RawURLEncoding.EncodeToString
	ticket := encode(raw)
	return config.URL + "/#" + ticket + "." + encode(workerMAC(config.Key, "profile:"+ticket)), nil
}

func workerQuotaReached(client *model.Client) bool {
	return client.Volume > 0 && client.Up+client.Down > client.Volume
}

func (MasqueWorkerService) Profile(originKey, ticket string) ([]byte, error) {
	config, err := loadMasqueWorker()
	if err != nil || config.URL == "" || len(config.Key) != 32 || !hmac.Equal([]byte(originKey), []byte(config.originKey())) {
		return nil, errWorkerProfileUnavailable
	}
	if len(ticket) > 256 {
		return nil, errWorkerProfileUnavailable
	}
	payload, signature, ok := strings.Cut(ticket, ".")
	decode := base64.RawURLEncoding.Strict().DecodeString
	mac, err := decode(signature)
	if !ok || err != nil || !hmac.Equal(mac, workerMAC(config.Key, "profile:"+payload)) {
		return nil, errWorkerProfileUnavailable
	}
	raw, err := decode(payload)
	var claims masqueWorkerTicket
	if err != nil || json.Unmarshal(raw, &claims) != nil || claims.Expires <= time.Now().Unix() {
		return nil, errWorkerProfileUnavailable
	}
	client, err := loadMasqueClient(claims.Client)
	if err != nil || client.CreatedAt != claims.ClientCreated || workerQuotaReached(client) {
		return nil, errWorkerProfileUnavailable
	}
	profile, err := masqueProfileForClient(client, claims.Inbound)
	if err != nil {
		return nil, errWorkerProfileUnavailable
	}
	if err := config.applySpectrum(profile, claims.Inbound); err != nil {
		return nil, errWorkerProfileUnavailable
	}
	return json.MarshalIndent(profile, "", "  ")
}

func (c masqueWorkerConfig) applySpectrum(profile *masque.Profile, inboundID uint) error {
	if c.SpectrumInbound != inboundID {
		return nil
	}
	if profile.HTTPVersion != 2 || net.JoinHostPort(profile.Server, strconv.Itoa(int(profile.ServerPort))) != c.SpectrumOrigin {
		return errors.New("the MASQUE inbound changed; redeploy the Worker to update its Spectrum origin")
	}
	// Spectrum passes encrypted TCP through, so the existing TLS SNI and pins
	// still describe the MASQUE inbound, not the public Spectrum hostname.
	profile.Server, profile.ServerPort = c.SpectrumHost, c.SpectrumPort
	return nil
}
