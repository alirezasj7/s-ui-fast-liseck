package service

import (
	"encoding/json"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/core/protocol/fastliseck"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

func TestFastLiseckManagedClientProfile(t *testing.T) {
	previous := corePtr
	NewConfigService(core.NewCore())
	t.Cleanup(func() { corePtr = previous })
	if err := database.InitDB(filepath.Join(t.TempDir(), "panel.db")); err != nil {
		t.Fatal(err)
	}
	db := database.GetDB()
	s := InboundService{}
	if err := s.Save(db, "new", json.RawMessage(`{"tag":"fl","type":"fast-liseck","listen_port":9091,"public_host":"vpn.example.com","public_port":3528}`), "", "panel.example.com"); err != nil {
		t.Fatal(err)
	}
	var in model.Inbound
	if err := db.Where("tag = ?", "fl").First(&in).Error; err != nil {
		t.Fatal(err)
	}
	var options fastliseck.Options
	if err := json.Unmarshal(in.Options, &options); err != nil || options.PrivateKey == "" {
		t.Fatal("server key was not persisted", err)
	}
	if options.KernelRouting == nil || *options.KernelRouting {
		t.Fatal("new Fast Liseck inbound must use the built-in listener by default")
	}
	assignments, _ := json.Marshal([]uint{in.Id})
	data, _ := json.Marshal(model.Client{Name: "alice", Enable: true,
		Inbounds: assignments, Config: json.RawMessage("{}"), Links: json.RawMessage("[]")})
	if _, err := s.ClientService.Save(db, "new", data, "panel.example.com"); err != nil {
		t.Fatal(err)
	}
	var client model.Client
	if err := db.Where("name = ?", "alice").First(&client).Error; err != nil {
		t.Fatal(err)
	}
	profile, err := s.FastLiseckProfile(client.Id, in.Id)
	if err != nil || !strings.Contains(string(profile), "vpn.example.com:3528") {
		t.Fatal("managed profile missing", err)
	}
	compiled, err := s.GetAllConfig(db)
	if err != nil || len(compiled) != 1 || !strings.Contains(string(compiled[0]), "alice") {
		t.Fatal("enabled client not configured as a peer", err)
	}
	var runtimeOptions fastliseck.Options
	if err := json.Unmarshal(compiled[0], &runtimeOptions); err != nil || runtimeOptions.Port != 9091 {
		t.Fatal("the exported port changed the local listener", err)
	}
	client.FastLiseckDevices = 2
	data, err = json.Marshal(client)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := s.ClientService.Save(db, "edit", data, "panel.example.com")
	if err != nil || len(changed) != 1 || changed[0] != in.Id {
		t.Fatal("changing the device count did not schedule a peer refresh", changed, err)
	}
	phone, err := s.FastLiseckProfile(client.Id, in.Id)
	if err != nil || string(phone) != string(profile) {
		t.Fatal("the primary profile changed after adding a device", err)
	}
	laptop, err := s.FastLiseckDeviceProfile(client.Id, in.Id, 2, 1510)
	if err != nil || !strings.Contains(string(laptop), "Address = 10.128.0.2/32") ||
		!strings.Contains(string(laptop), "# fastliseckframesize = 1510") || strings.Contains(string(laptop), "FastLiseckFrameSize") {
		t.Fatal("the second device did not receive a compatible legacy profile", err)
	}
	if _, err = s.FastLiseckDeviceProfile(client.Id, in.Id, 3, 1360); err == nil {
		t.Fatal("a profile was generated for a device outside the client's limit")
	}
	compiled, err = s.GetAllConfig(db)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(compiled[0], &runtimeOptions); err != nil || len(runtimeOptions.Users) != 2 ||
		runtimeOptions.Users[0].Name != runtimeOptions.Users[1].Name ||
		runtimeOptions.Users[0].PublicKey == runtimeOptions.Users[1].PublicKey {
		t.Fatal("device peers do not have distinct keys under the same account", err)
	}
	client.FastLiseckDevices = 0
	data, err = json.Marshal(client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ClientService.Save(db, "edit", data, "panel.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.FastLiseckDeviceProfile(client.Id, in.Id, 2, 1360); err != nil {
		t.Fatal("editing from an older client cleared the device count", err)
	}
	if err = db.Model(&client).Update("enable", false).Error; err != nil {
		t.Fatal(err)
	}
	compiled, err = s.GetAllConfig(db)
	if err != nil || len(compiled) != 1 || strings.Contains(string(compiled[0]), "alice") {
		t.Fatal("disabled client still configured as a peer", err)
	}
	if _, err = s.FastLiseckProfile(client.Id, in.Id); err == nil {
		t.Fatal("disabled client still has a downloadable profile")
	}
}

func TestFastLiseckKernelChoiceSurvivesOlderPanelEdits(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "panel.db")); err != nil {
		t.Fatal(err)
	}
	db := database.GetDB()
	in := model.Inbound{Type: fastliseck.Type, Tag: "fl", Options: json.RawMessage(`{"listen_port":9091,"kernel_routing":true}`)}
	if err := prepareFastLiseck(db, &in, "panel.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&in).Error; err != nil {
		t.Fatal(err)
	}
	in.Options = json.RawMessage(`{"listen_port":9092}`)
	if err := prepareFastLiseck(db, &in, "panel.example.com"); err != nil {
		t.Fatal(err)
	}
	var options fastliseck.Options
	if err := json.Unmarshal(in.Options, &options); err != nil {
		t.Fatal(err)
	}
	if options.KernelRouting == nil || !*options.KernelRouting {
		t.Fatal("an edit without the kernel routing setting cleared the stored choice")
	}
}

func TestFastLiseckCoreStartsWhenKernelListenerCannotBind(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux transparent sockets")
	}
	t.Setenv("SUI_FAST_LISECK_KERNEL_ROUTING", "1")
	listener, err := net.Listen("tcp4", fastLiseckKernelListener)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	if err := database.InitDB(filepath.Join(t.TempDir(), "panel.db")); err != nil {
		t.Fatal(err)
	}
	previous := corePtr
	c := core.NewCore()
	s := NewConfigService(c)
	t.Cleanup(func() {
		c.Stop()
		corePtr = previous
	})
	if err := s.startCoreWithConfig(""); err != nil {
		t.Fatal(err)
	}
	if !c.IsRunning() {
		t.Fatal("core did not start without the optional kernel listener")
	}
}
