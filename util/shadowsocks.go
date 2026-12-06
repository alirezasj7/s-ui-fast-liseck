package util

import (
	"encoding/json"
	"net/url"
	"strings"
)

const Shadowsocks2022ChaCha20 = "2022-blake3-chacha20-poly1305"

func ShadowsocksClientConfigKey(method string) string {
	switch method {
	case "2022-blake3-aes-128-gcm":
		return "shadowsocks16"
	default:
		return "shadowsocks"
	}
}

func ShadowsocksClientPassword(method, inboundPassword, clientPassword string) string {
	if method == Shadowsocks2022ChaCha20 {
		return inboundPassword
	}
	if strings.HasPrefix(method, "2022-") {
		return inboundPassword + ":" + clientPassword
	}
	return clientPassword
}

func shadowsocks2022URI(u url.URL, method, password string) string {
	u.User = nil
	info := url.QueryEscape(method) + ":" + url.QueryEscape(password)
	return strings.Replace(u.String(), "ss://", "ss://"+info+"@", 1)
}

// Cached local links from previous versions can contain Base64URL userinfo.
// SIP002 prescribes percent-encoded userinfo for Shadowsocks 2022.
func NormalizeLocalShadowsocks2022Links(raw json.RawMessage) json.RawMessage {
	var links []map[string]string
	if json.Unmarshal(raw, &links) != nil {
		return raw
	}
	changed := false
	for _, link := range links {
		if link["type"] != "local" || !strings.HasPrefix(link["uri"], "ss://") {
			continue
		}
		u, err := url.Parse(link["uri"])
		if err != nil || u.User == nil {
			continue
		}
		if _, hasPassword := u.User.Password(); hasPassword {
			continue
		}
		decoded, err := decodeBase64(u.User.Username())
		if err != nil {
			continue
		}
		method, password, ok := strings.Cut(string(decoded), ":")
		if ok && strings.HasPrefix(method, "2022-") {
			link["uri"] = shadowsocks2022URI(*u, method, password)
			changed = true
		}
	}
	if changed {
		result, err := json.Marshal(links)
		if err == nil {
			return result
		}
	}
	return raw
}
