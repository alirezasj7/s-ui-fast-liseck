package service

import (
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

func TestInboundPortChangeKeepsOldListenerOnConflict(t *testing.T) {
	s := enableTestService(t)
	reserve := func() net.Listener {
		t.Helper()
		socket, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { socket.Close() })
		return socket
	}
	previous, next, occupied := reserve(), reserve(), reserve()
	config := func(id uint, socket net.Listener) string {
		return fmt.Sprintf(`{"id":%d,"tag":"custom-port","type":"shadowsocks","method":"none","listen":"127.0.0.1","listen_port":%d}`, id, socket.Addr().(*net.TCPAddr).Port)
	}
	previous.Close()
	next.Close()
	saveInbound(t, s, "new", config(0, previous))
	db := database.GetDB()
	var stored model.Inbound
	if err := db.Where("tag = ?", "custom-port").First(&stored).Error; err != nil {
		t.Fatal(err)
	}
	raw, err := (&ConfigService{}).getConfig(`{"log":{"level":"error"},"route":{"final":"direct"}}`, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := corePtr.Start(*raw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { corePtr.Stop() })
	checkListening := func(socket net.Listener) {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", socket.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	checkListening(previous)

	tx := db.Begin()
	defer tx.Rollback()
	err = s.Save(tx, "edit", json.RawMessage(config(stored.Id, occupied)), "", "localhost")
	tx.Rollback()
	if err == nil {
		t.Fatal("an occupied port was accepted")
	}
	checkListening(previous)

	saveInbound(t, s, "edit", config(stored.Id, next))
	checkListening(next)
	if conn, err := net.DialTimeout("tcp4", previous.Addr().String(), time.Second); err == nil {
		conn.Close()
		t.Fatal("the old port still accepted connections after a successful change")
	}
}

func TestRetiredHysteria1IsExcludedFromInbounds(t *testing.T) {
	s := enableTestService(t)
	db := database.GetDB()
	legacy := model.Inbound{
		Type: "hysteria", Tag: "legacy", Enable: true,
		Options: json.RawMessage(`{"listen_port":443}`),
	}
	if err := db.Create(&legacy).Error; err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetAllConfig(db); err != nil || len(got) != 0 {
		t.Fatalf("legacy inbound entered the core config: %v, %v", got, err)
	}
	if err := s.Save(db, "new", json.RawMessage(`{"type":"hysteria","tag":"new","listen_port":443}`), "", "localhost"); err == nil {
		t.Fatal("new Hysteria 1 inbound was accepted")
	}
	if err := (&OutboundService{}).Save(db, "new", json.RawMessage(`{"type":"hysteria","tag":"new"}`)); err == nil {
		t.Fatal("new Hysteria 1 outbound was accepted")
	}
}
