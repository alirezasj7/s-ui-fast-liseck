// masque-client exposes a local SOCKS5 and HTTP proxy for a panel profile.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/core/protocol/masque"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/mixed"
)

func main() {
	profilePath := flag.String("profile", "", "path to the MASQUE JSON profile from S-UI")
	port := flag.Uint("port", 2080, "local SOCKS5 and HTTP proxy port on 127.0.0.1")
	flag.Parse()
	if err := run(*profilePath, *port); err != nil {
		log.Fatal(err)
	}
}

func run(profilePath string, port uint) error {
	if profilePath == "" || port == 0 || port > 65535 {
		return errors.New("pass -profile PATH and a local port between 1 and 65535")
	}
	raw, err := os.ReadFile(profilePath)
	if err != nil {
		return err
	}
	var profile masque.Profile
	if err := json.Unmarshal(raw, &profile); err != nil {
		return fmt.Errorf("read MASQUE profile: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ingress := core.InboundRegistry()
	mixed.RegisterInbound(ingress)
	egress := core.OutboundRegistry()
	masque.RegisterClient(egress)
	ctx = core.Context(ctx, ingress, egress, core.EndpointRegistry(), core.DNSTransportRegistry(),
		core.ServiceRegistry(), core.CertificateProviderRegistry())
	profile.Tag = "upstream"
	outbound := struct {
		Type string `json:"type"`
		masque.Profile
	}{Type: masque.ClientType, Profile: profile}
	raw, err = json.Marshal(map[string]any{
		"inbounds":  []map[string]any{{"type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": port}},
		"outbounds": []any{outbound},
		"route":     map[string]string{"final": profile.Tag},
	})
	if err != nil {
		return err
	}
	var options option.Options
	if err := options.UnmarshalJSONContext(ctx, raw); err != nil {
		return err
	}
	instance, err := core.NewBox(core.Options{Context: ctx, Options: options})
	if err != nil {
		return err
	}
	defer instance.Close()
	if err := instance.Start(); err != nil {
		return err
	}
	log.Println("MASQUE connected. Local SOCKS5 / HTTP proxy:", net.JoinHostPort("127.0.0.1", strconv.FormatUint(uint64(port), 10)))
	<-ctx.Done()
	return nil
}
