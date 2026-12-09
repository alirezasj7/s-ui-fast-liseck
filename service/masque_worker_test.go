package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alireza0/s-ui/core/protocol/masque"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

func TestMASQUEWorkerOriginPreflight(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Masque-Worker") != "" {
			t.Error("origin check must not send credentials")
		}
		if r.URL.Path == "/panel/"+MasqueWorkerProfilePath {
			w.Header().Set(MasqueWorkerOriginHeader, "1")
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	if err := checkMasqueWorkerOrigin(t.Context(), server.Client(), server.URL+"/panel/"+MasqueWorkerProfilePath); err != nil {
		t.Fatal(err)
	}
	if err := checkMasqueWorkerOrigin(t.Context(), server.Client(), server.URL+"/wrong-path"); err == nil {
		t.Fatal("accepted a generic 404 instead of the profile route")
	}
}

func TestMASQUEWorkerRelayProfile(t *testing.T) {
	config := masqueWorkerConfig{
		MasqueWorkerSettings: MasqueWorkerSettings{
			URL: "https://s-ui.example.workers.dev", RelayPanelInbound: 1, RelayWarpInbound: 2,
		},
		Key:          make([]byte, 32),
		RelayOrigins: map[uint]string{1: "192.0.2.10:443", 2: "192.0.2.10:7443"},
	}
	user := &model.Client{Id: 7, CreatedAt: 123, Expiry: 9999}
	for _, sample := range []struct {
		id   uint
		port uint16
		tag  string
	}{{1, 443, "vpn · Panel IP"}, {2, 7443, "vpn · Cloudflare WARP"}} {
		profile := masque.Profile{
			Server: "192.0.2.10", ServerPort: sample.port, HTTPVersion: 2, Tag: "vpn",
			TLS: map[string]any{"server_name": "cert.example"}, Username: "7", Password: "sample",
		}
		if err := config.applyTransport(&profile, user, sample.id); err != nil {
			t.Fatal(err)
		}
		if profile.Server != "s-ui.example.workers.dev" || profile.ServerPort != 443 ||
			profile.WorkerRelay.URL != "wss://s-ui.example.workers.dev/masque-relay" ||
			profile.TLS["server_name"] != "cert.example" || profile.Tag != sample.tag || profile.Username != "7" {
			t.Fatalf("incorrect relayed profile for inbound %d", sample.id)
		}
		payload, signature, ok := strings.Cut(profile.WorkerRelay.Token, ".")
		claims, err := base64.RawURLEncoding.DecodeString(payload)
		var ticket masqueWorkerTicket
		if !ok || err != nil || json.Unmarshal(claims, &ticket) != nil ||
			ticket.Inbound != sample.id || ticket.Client != user.Id || ticket.Expires != user.Expiry ||
			signature != base64.RawURLEncoding.EncodeToString(workerMAC(config.relayKey(), "relay:"+payload)) {
			t.Fatalf("relay ticket is not scoped to the client and inbound %d", sample.id)
		}
	}
	stale := masque.Profile{Server: "192.0.2.10", ServerPort: 7444, HTTPVersion: 2}
	if err := config.applyTransport(&stale, user, 2); err == nil {
		t.Fatal("relay profile must reject a stale destination")
	}
}

func TestMASQUEWorkerDeploymentAndDelivery(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "worker.db")); err != nil {
		t.Fatal(err)
	}
	db := database.GetDB()
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })

	inbound := model.Inbound{Type: masque.Type, Tag: "h2", Enable: true,
		Options: json.RawMessage(fmt.Sprintf(`{"public_host":"origin.example","listen_port":443,"public_port":9443,"http_version":2,"server_name":"cert.example","masque_secret":%q}`,
			base64.RawURLEncoding.EncodeToString(make([]byte, 32))))}
	if err := db.Create(&inbound).Error; err != nil {
		t.Fatal(err)
	}
	client := model.Client{Enable: true, Name: "worker-user", Volume: 100,
		Inbounds: json.RawMessage(fmt.Sprintf("[%d]", inbound.Id))}
	if err := db.Create(&client).Error; err != nil {
		t.Fatal(err)
	}

	const account = "0123456789abcdef0123456789abcdef"
	const token = "test-cloudflare-api-token"
	const apiPath = "/accounts/" + account + "/workers"
	var mu sync.Mutex
	var workerName, originKey string
	deploys := 0
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":10000}]}`)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == apiPath+"/subdomain":
			fmt.Fprint(w, `{"success":true,"result":{"subdomain":"example"}}`)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, apiPath+"/scripts/s-ui-masque-"):
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var metadata struct {
				Main     string `json:"main_module"`
				Bindings []struct{ Name, Type, Text string }
			}
			if err := json.Unmarshal([]byte(r.FormValue("metadata")), &metadata); err != nil {
				t.Error(err)
			}
			part, header, err := r.FormFile(metadata.Main)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, _ := io.ReadAll(part)
			part.Close()
			if !bytes.Equal(raw, masqueWorkerModule) || header.Header.Get("Content-Type") != "application/javascript+module" {
				t.Error("upload did not include the Worker module")
			}
			values := make(map[string]string)
			for _, binding := range metadata.Bindings {
				values[binding.Name] = binding.Text
				if binding.Name == "PANEL_KEY" && binding.Type != "secret_text" {
					t.Error("the panel key must be uploaded as a secret binding")
				}
			}
			if values["PANEL_PROFILE"] != "https://panel.example/subdir/masque-worker/profile" ||
				values["MASQUE_ORIGIN"] != "origin.example:9443" || values["PANEL_KEY"] == "" {
				t.Error("incorrect HTTPS callback, Spectrum destination or origin key")
			}
			name := strings.TrimPrefix(r.URL.Path, apiPath+"/scripts/")
			if deploys > 0 && (name != workerName || originKey != values["PANEL_KEY"]) {
				t.Error("redeployment changed the Worker name or origin key")
			}
			workerName, originKey = name, values["PANEL_KEY"]
			deploys++
			fmt.Fprint(w, `{"success":true,"result":{}}`)
		case r.Method == http.MethodPost && r.URL.Path == apiPath+"/scripts/"+workerName+"/subdomain":
			raw, _ := io.ReadAll(r.Body)
			if string(raw) != `{"enabled":true,"previews_enabled":false}` {
				t.Error("incorrect workers.dev settings")
			}
			fmt.Fprint(w, `{"success":true,"result":{"enabled":true}}`)
		default:
			t.Errorf("unexpected Cloudflare call: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cf.Close()

	request := MasqueWorkerDeployment{
		APIToken: token,
		MasqueWorkerSettings: MasqueWorkerSettings{AccountID: account, PanelURL: "https://panel.example/subdir",
			SpectrumInbound: inbound.Id, SpectrumHost: "edge.example", SpectrumPort: 7443},
	}
	verifyOrigin := func(_ context.Context, profileURL string) error {
		if profileURL != "https://panel.example/subdir/masque-worker/profile" {
			t.Errorf("unexpected origin verification URL: %s", profileURL)
		}
		return nil
	}
	settings, err := deployMasqueWorker(t.Context(), request, cf.URL, verifyOrigin)
	mu.Lock()
	deployedName, deployedKey := workerName, originKey
	mu.Unlock()
	if err != nil || settings.URL != "https://"+deployedName+".example.workers.dev" {
		t.Fatalf("deploy: %v, %v", settings, err)
	}
	worker := MasqueWorkerService{}
	stored, err := worker.Settings()
	if err != nil || stored != settings {
		t.Fatalf("reload settings: %v %v", stored, err)
	}
	row, err := (&SettingService{}).getSetting(masqueWorkerKey)
	if err != nil || strings.Contains(row.Value, token) {
		t.Fatal("Cloudflare API token must not be stored")
	}
	panelSettings, err := (&SettingService{}).GetAllSetting()
	if err != nil || (*panelSettings)[masqueWorkerKey] != "" {
		t.Fatal("the general settings API must not expose the Worker key")
	}
	link, err := worker.Link(client.Id, inbound.Id, 7)
	if err != nil || !strings.HasPrefix(link, settings.URL+"/#") {
		t.Fatalf("link: %v", err)
	}
	_, ticket, _ := strings.Cut(link, "#")

	if _, err := deployMasqueWorker(t.Context(), request, cf.URL, verifyOrigin); err != nil {
		t.Fatal(err)
	}
	request.APIToken = "wrong-token"
	request.SpectrumPort = 9999
	if _, err := deployMasqueWorker(t.Context(), request, cf.URL, verifyOrigin); err == nil {
		t.Fatal("accepted invalid token")
	}
	if stored, _ := worker.Settings(); stored.SpectrumPort != settings.SpectrumPort {
		t.Fatal("failed deployment changed the panel configuration")
	}

	raw, err := worker.Profile(deployedKey, ticket)
	if err != nil {
		t.Fatal(err)
	}
	var edge, direct masque.Profile
	baseline, err := (&InboundService{}).MasqueProfile(client.Id, inbound.Id)
	if err != nil || json.Unmarshal(baseline, &direct) != nil || json.Unmarshal(raw, &edge) != nil {
		t.Fatalf("cannot decode profiles: %v", err)
	}
	if edge.Server != "edge.example" || edge.ServerPort != 7443 ||
		direct.Server != "origin.example" || direct.ServerPort != 9443 ||
		edge.Username != direct.Username || edge.Password != direct.Password ||
		edge.HTTPVersion != 2 || edge.TLS["server_name"] != "cert.example" {
		t.Fatal("Spectrum profile did not preserve the client identity and TLS settings")
	}
	for _, invalid := range []struct{ key, ticket string }{
		{"wrong-key", ticket},
		{deployedKey, ticket + "A"},
		{deployedKey, ""},
	} {
		if _, err := worker.Profile(invalid.key, invalid.ticket); err == nil {
			t.Fatal("accepted an invalid Worker origin key or ticket")
		}
	}
	for _, change := range []struct {
		field             string
		invalid, original any
	}{
		{"up", int64(101), int64(0)},
		{"enable", false, true},
		{"inbounds", json.RawMessage("[]"), client.Inbounds},
		{"expiry", time.Now().Add(-time.Hour).Unix(), int64(0)},
		{"created_at", client.CreatedAt + 1, client.CreatedAt},
	} {
		if err := db.Model(&client).Update(change.field, change.invalid).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := worker.Profile(deployedKey, ticket); err == nil {
			t.Fatalf("returned a profile with invalid %s", change.field)
		}
		if err := db.Model(&client).Update(change.field, change.original).Error; err != nil {
			t.Fatal(err)
		}
	}
	config, err := loadMasqueWorker()
	if err != nil {
		t.Fatal(err)
	}
	past, _ := json.Marshal(masqueWorkerTicket{Client: client.Id, Inbound: inbound.Id, ClientCreated: client.CreatedAt, Expires: time.Now().Unix() - 1})
	encoded := base64.RawURLEncoding.EncodeToString(past)
	pastTicket := encoded + "." + base64.RawURLEncoding.EncodeToString(workerMAC(config.Key, "profile:"+encoded))
	if _, err := worker.Profile(deployedKey, pastTicket); err == nil {
		t.Fatal("accepted an expired ticket")
	}
}
