package service

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"time"
)

const cloudflareWorkersAPI = "https://api.cloudflare.com/client/v4"

//go:embed masque_worker.mjs
var masqueWorkerModule []byte

func uploadMasqueWorker(ctx context.Context, baseURL, token string, config masqueWorkerConfig) (string, error) {
	client := &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	accountURL := baseURL + "/accounts/" + config.AccountID + "/workers"
	var subdomain struct {
		Subdomain string `json:"subdomain"`
	}
	if err := callCloudflare(ctx, client, token, http.MethodGet, accountURL+"/subdomain", "", nil, &subdomain); err != nil {
		return "", fmt.Errorf("read the account's workers.dev subdomain: %w", err)
	}
	if !dnsLabelPattern.MatchString(subdomain.Subdomain) {
		return "", errors.New("register a workers.dev subdomain on the Cloudflare account first")
	}

	type binding struct {
		Name string `json:"name"`
		Type string `json:"type"`
		Text string `json:"text"`
	}
	metadata := struct {
		MainModule        string    `json:"main_module"`
		CompatibilityDate string    `json:"compatibility_date"`
		Bindings          []binding `json:"bindings"`
		Observability     struct {
			Enabled bool `json:"enabled"`
		} `json:"observability"`
	}{
		MainModule:        "masque_worker.mjs",
		CompatibilityDate: "2026-11-19",
		Bindings: []binding{
			{Name: "PANEL_PROFILE", Type: "plain_text", Text: config.PanelURL + MasqueWorkerProfilePath},
			{Name: "PANEL_KEY", Type: "secret_text", Text: config.originKey()},
		},
	}
	if config.SpectrumOrigin != "" {
		metadata.Bindings = append(metadata.Bindings, binding{Name: "MASQUE_ORIGIN", Type: "plain_text", Text: config.SpectrumOrigin})
	}
	if len(config.RelayOrigins) > 0 {
		origins, err := json.Marshal(config.RelayOrigins)
		if err != nil {
			return "", err
		}
		metadata.Bindings = append(metadata.Bindings,
			binding{Name: "MASQUE_RELAY_ORIGINS", Type: "plain_text", Text: string(origins)},
			binding{Name: "MASQUE_RELAY_KEY", Type: "secret_text", Text: base64.RawURLEncoding.EncodeToString(config.relayKey())},
		)
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="metadata"`},
		"Content-Type":        {"application/json"},
	})
	if err != nil {
		return "", err
	}
	if err := json.NewEncoder(part).Encode(metadata); err != nil {
		return "", err
	}
	part, err = writer.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="masque_worker.mjs"; filename="masque_worker.mjs"`},
		"Content-Type":        {"application/javascript+module"},
	})
	if err != nil {
		return "", err
	}
	if _, err := part.Write(masqueWorkerModule); err != nil {
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	scriptURL := accountURL + "/scripts/" + config.Name
	if err := callCloudflare(ctx, client, token, http.MethodPut, scriptURL, writer.FormDataContentType(), &body, nil); err != nil {
		return "", fmt.Errorf("upload the MASQUE Worker: %w", err)
	}
	flags := bytes.NewBufferString(`{"enabled":true,"previews_enabled":false}`)
	if err := callCloudflare(ctx, client, token, http.MethodPost, scriptURL+"/subdomain", "application/json", flags, nil); err != nil {
		return "", fmt.Errorf("enable the Worker on workers.dev: %w", err)
	}
	return "https://" + config.Name + "." + subdomain.Subdomain + ".workers.dev", nil
}

func callCloudflare(ctx context.Context, client *http.Client, token, method, endpoint, contentType string, body io.Reader, result any) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare API request failed: %w", err)
	}
	defer resp.Body.Close()
	var envelope struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
		Errors  []struct {
			Code int `json:"code"`
		} `json:"errors"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&envelope)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || err != nil || !envelope.Success {
		if len(envelope.Errors) > 0 {
			return fmt.Errorf("Cloudflare HTTP %d (code %d)", resp.StatusCode, envelope.Errors[0].Code)
		}
		return fmt.Errorf("Cloudflare HTTP %d", resp.StatusCode)
	}
	if result == nil {
		return nil
	}
	return json.Unmarshal(envelope.Result, result)
}
