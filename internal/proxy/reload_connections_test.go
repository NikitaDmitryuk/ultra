package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

type failingCloseFeature struct{}

func (failingCloseFeature) Type() interface{} { return (*failingCloseFeature)(nil) }
func (failingCloseFeature) Start() error      { return nil }
func (failingCloseFeature) Close() error      { return errors.New("fixture close failure") }

func TestReloadCloseFailureRemainsFailClosed(t *testing.T) {
	var r Runner
	if err := r.StartJSON([]byte(`{"outbounds":[{"protocol":"freedom","tag":"before"}]}`)); err != nil {
		t.Fatal(err)
	}
	// Features can only be registered before the instance starts; use a separate
	// prepared core to exercise the same close path deterministically.
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.AddFeature(failingCloseFeature{}); err != nil {
		t.Fatal(err)
	}
	r.inst = inst
	if err := r.Reload([]byte(`{"outbounds":[{"protocol":"freedom","tag":"after"}]}`)); err == nil {
		t.Fatal("reload accepted failed close")
	}
	if r.Instance() != inst {
		t.Fatal("lost reference to core with failed close")
	}
	if err := r.Reload([]byte(`{"outbounds":[{"protocol":"freedom","tag":"after"}]}`)); err == nil {
		t.Fatal("subsequent reload accepted")
	}
	if err := r.Close(); err == nil {
		t.Fatal("shutdown forgot failed close")
	}
}

func TestReloadSucceedsAfterSlowDrain(t *testing.T) {
	config := func(tag string) []byte {
		return []byte(fmt.Sprintf(`{"outbounds":[{"protocol":"freedom","tag":%q}]}`, tag))
	}
	var r Runner
	if err := r.StartJSON(config("before")); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	manager := r.Instance().GetFeature(outbound.ManagerType()).(outbound.Manager)
	handler := manager.ListHandlers(context.Background())[0].(*measuredOutbound)
	handler.active.Add(1)
	done := make(chan error, 1)
	go func() { done <- r.Reload(config("after")) }()
	select {
	case <-handler.ctx.Done():
	case err := <-done:
		handler.active.Done()
		t.Fatalf("reload returned before drain started: %v", err)
	case <-time.After(5 * time.Second):
		handler.active.Done()
		t.Fatal("drain did not start")
	}
	select {
	case err := <-done:
		handler.active.Done()
		t.Fatalf("reload returned before drain completed: %v", err)
	case <-time.After(5200 * time.Millisecond):
	}
	handler.active.Done()
	if err := <-done; err != nil {
		t.Fatalf("slow drain prevented reload: %v", err)
	}
	if err := r.Reload(config("next")); err != nil {
		t.Fatalf("subsequent reload failed: %v", err)
	}
	if got := r.Status().Count; got != 3 {
		t.Fatalf("reload count = %d, want 3", got)
	}
}

func TestReloadTerminatesEstablishedTransfer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); _, _ = io.Copy(c, c) }()
		}
	}()
	var r Runner
	config := func(tag string) []byte {
		return []byte(fmt.Sprintf(`{"outbounds":[{"protocol":"freedom","tag":%q}]}`, tag))
	}
	if err = r.StartJSON(config("before")); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	destination := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(listener.Addr().(*net.TCPAddr).Port))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, r.Instance(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	exchange := func() error {
		if _, e := conn.Write([]byte("x")); e != nil {
			return e
		}
		_, e := io.ReadFull(conn, make([]byte, 1))
		return e
	}
	if err = exchange(); err != nil {
		t.Fatal(err)
	}
	if err = r.Reload(config("after")); err != nil {
		t.Fatal(err)
	}
	if err = exchange(); err == nil {
		t.Fatal("old transfer survives successful reload")
	}
	fresh, err := core.Dial(ctx, r.Instance(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fresh.Close() }()
	if _, err = fresh.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(fresh, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
}
