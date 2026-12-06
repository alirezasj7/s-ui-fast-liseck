package util

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/alireza0/s-ui/database/model"
)

func TestShadowsocks2022ExportAndCachedLinks(t *testing.T) {
	const method = "2022-blake3-aes-128-gcm"
	const serverKey = "server+key/=="
	const clientKey = "client/key+=="
	wantPassword := serverKey + ":" + clientKey
	addresses := []map[string]interface{}{
		{"server": "vpn.example.com", "server_port": float64(24443), "remark": "SS 2022"},
	}
	client := map[string]map[string]interface{}{"shadowsocks16": {"password": clientKey}}
	links := shadowsocksLink(client, map[string]interface{}{"method": method, "password": serverKey}, addresses)
	if len(links) != 1 || !strings.HasPrefix(links[0], "ss://"+method+":server%2Bkey%2F%3D%3D%3Aclient%2Fkey%2B%3D%3D@") {
		t.Fatal("2022 credentials were not exported as SIP002 percent-encoded userinfo")
	}
	got, _, err := GetOutbound(links[0], 0)
	if err != nil || (*got)["password"] != wantPassword {
		t.Fatal("2022 link did not round-trip with the same keys")
	}
	old := "ss://" + base64.RawURLEncoding.EncodeToString([]byte(method+":"+wantPassword)) + "@vpn.example.com:24443#SS%202022"
	raw, err := json.Marshal([]map[string]string{{"type": "local", "uri": old}, {"type": "external", "uri": old}})
	if err != nil {
		t.Fatal(err)
	}
	var decoded []map[string]string
	if err := json.Unmarshal(NormalizeLocalShadowsocks2022Links(raw), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded[0]["uri"] != links[0] || decoded[1]["uri"] != old {
		t.Fatal("cached link normalization did not preserve its intended scope")
	}
	chacha := shadowsocksLink(nil, map[string]interface{}{"method": Shadowsocks2022ChaCha20, "password": serverKey}, addresses)
	u, err := url.Parse(chacha[0])
	if err != nil {
		t.Fatal(err)
	}
	if key, _ := u.User.Password(); key != serverKey {
		t.Fatal("ChaCha20 link should contain a single inbound key")
	}
}

func TestInboundPortChangeUpdatesOnlyAddressWithoutOverride(t *testing.T) {
	inbound := &model.Inbound{
		Type: "shadowsocks", Tag: "ss", Addrs: json.RawMessage(`[{"server":"vpn.example.com"},{"server":"nat.example.com","server_port":44444}]`),
		Options: json.RawMessage(`{"listen_port":31999,"method":"2022-blake3-aes-128-gcm","password":"server-key"}`),
	}
	links := LinkGenerator(json.RawMessage(`{"shadowsocks16":{"password":"client-key"}}`), inbound, "vpn.example.com", "")
	if len(links) != 2 || !strings.Contains(links[0], "@vpn.example.com:31999#") || !strings.Contains(links[1], "@nat.example.com:44444#") {
		t.Fatal("export must inherit the listen port and preserve an explicit public port")
	}
}

// Shadowsocks links come base64-encoded in several flavours; strict standard
// decoding rejected most of them and the node vanished from Clash output,
// while the link subscription passed the line through untouched (#1281).
func TestShadowsocksLinkFormats(t *testing.T) {
	const method = "2022-blake3-aes-256-gcm"
	const password = "bWFza2VkLXZhbHVlMDAwMDAwMDAwMDAwMDAwMDAwMDA=:bWFza2VkLXZhbHVlMDAwMDAwMDAwMDAwMDAwMDAwMDA="
	userInfo := method + ":" + password

	cases := map[string]string{
		"padded standard":   base64.StdEncoding.EncodeToString([]byte(userInfo)) + "@[240e:1:2::1234]:22851",
		"unpadded url-safe": base64.RawURLEncoding.EncodeToString([]byte(userInfo)) + "@[240e:1:2::1234]:22851",
		"plugin path":       base64.RawURLEncoding.EncodeToString([]byte(userInfo)) + "@[240e:1:2::1234]:22851/?plugin=none",
		"legacy whole":      base64.StdEncoding.EncodeToString([]byte(userInfo + "@[240e:1:2::1234]:22851")),
		"legacy unpadded":   base64.RawURLEncoding.EncodeToString([]byte(userInfo + "@[240e:1:2::1234]:22851")),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			out, tag, err := GetOutbound("ss://"+body+"#node", 0)
			if err != nil {
				t.Fatal(err)
			}
			o := *out
			if tag != "node" || o["method"] != method || o["password"] != password ||
				o["server"] != "240e:1:2::1234" || o["server_port"] != 22851 {
				t.Errorf("got %v", o)
			}
		})
	}
}

// vmess payloads are often unpadded too.
func TestVmessUnpaddedLink(t *testing.T) {
	payload := base64.RawStdEncoding.EncodeToString([]byte(`{"v":"2","ps":"vm","add":"1.2.3.4","port":"443","id":"b831381d-6324-4d53-ad4f-8cda48b30811","net":"tcp"}`))
	out, _, err := GetOutbound("vmess://"+payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if (*out)["server"] != "1.2.3.4" {
		t.Errorf("got %v", *out)
	}
}
