//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/proxy"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

type fakeRawConn struct{}

func (fakeRawConn) Control(fn func(uintptr)) error { fn(42); return nil }
func (fakeRawConn) Read(func(uintptr) bool) error  { return nil }
func (fakeRawConn) Write(func(uintptr) bool) error { return nil }

func TestRenderInterfaceBindsAllNetworkOutbounds(t *testing.T) {
	input := []byte(`{"outbounds":[{"protocol":"freedom"},
{"protocol":"socks","settings":{"address":"192.0.2.10","port":1080},"streamSettings":{"network":"tcp"}},
{"protocol":"blackhole"}]}`)
	data, err := render(input, "primary_xhttp_tls", "127.0.0.1:10808", "127.0.0.1:10809", "lo")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err = json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	for _, raw := range config["outbounds"].([]any) {
		outbound := raw.(map[string]any)
		if outbound["protocol"] == "blackhole" {
			continue
		}
		stream := outbound["streamSettings"].(map[string]any)
		if stream["sockopt"].(map[string]any)["interface"] != "lo" {
			t.Fatal("network outbound lost device binding", outbound)
		}
	}
	var runner proxy.Runner
	if err := runner.ValidateJSON(data); err != nil {
		t.Fatal("pinned Xray rejected interface configuration", err)
	}
	if _, err := render(input, "primary_xhttp_tls", "127.0.0.1:10808", "127.0.0.1:10809", "ultra-missing-interface"); err == nil {
		t.Fatal("missing interface accepted")
	}
	input = []byte(`{"outbounds":[{"protocol":"freedom","streamSettings":{"sockopt":{"mark":2}}}]}`)
	if _, err := render(input, "primary_xhttp_tls", "127.0.0.1:10808", "127.0.0.1:10809", "lo"); err == nil {
		t.Fatal("strict interface dialer would silently drop another socket option")
	}
}

func TestClientInterfaceControlFailsClosed(t *testing.T) {
	want := errors.New("binding denied")
	called := false
	control := boundSocketControl("physical-fixture", func(fd, level, option int, name string) error {
		called = true
		if fd != 42 || level != unix.SOL_SOCKET || option != unix.SO_BINDTODEVICE || name != "physical-fixture" {
			t.Fatal("incorrect device binding", fd, level, option, name)
		}
		return want
	})
	if err := control("tcp4", "192.0.2.10:443", fakeRawConn{}); !called || !errors.Is(err, want) {
		t.Fatal("mandatory interface failure was ignored", err)
	}
}

func TestValidateBoundDNSServer(t *testing.T) {
	for _, server := range []string{"127.0.0.53:53", "[2001:db8::53]:5353"} {
		if err := validateDNSServer(server); err != nil {
			t.Errorf("valid DNS resolver rejected: %s: %v", server, err)
		}
	}
	for _, server := range []string{"resolver.example:53", "127.0.0.53", "127.0.0.53:0", "127.0.0.53:65536"} {
		if err := validateDNSServer(server); err == nil {
			t.Errorf("invalid DNS resolver accepted: %s", server)
		}
	}
	if err := installInterfaceDialer("", "127.0.0.53:53"); err == nil {
		t.Fatal("explicit DNS server without interface accepted")
	}
}

func TestDiscoverBoundDNSServerUsesSystemdUpstreamForLoopbackStub(t *testing.T) {
	dir := t.TempDir()
	resolv := filepath.Join(dir, "resolv.conf")
	upstream := filepath.Join(dir, "systemd-resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver 127.0.0.53\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upstream, []byte("nameserver 192.0.2.53\n"), 0600); err != nil {
		t.Fatal(err)
	}
	server, err := discoverBoundDNSServer(resolv, upstream)
	if err != nil || server != "192.0.2.53:53" {
		t.Fatalf("upstream resolver = %q, err=%v", server, err)
	}
}

func TestDiscoverBoundDNSServerPrefersNonLoopbackSystemResolver(t *testing.T) {
	dir := t.TempDir()
	resolv := filepath.Join(dir, "resolv.conf")
	upstream := filepath.Join(dir, "systemd-resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver 127.0.0.53\nnameserver 192.0.2.54\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upstream, []byte("nameserver 192.0.2.53\n"), 0600); err != nil {
		t.Fatal(err)
	}
	server, err := discoverBoundDNSServer(resolv, upstream)
	if err != nil || server != "192.0.2.54:53" {
		t.Fatalf("configured resolver = %q, err=%v", server, err)
	}
}

func TestDiscoverBoundDNSServerFailsClearlyWithoutReachableResolver(t *testing.T) {
	dir := t.TempDir()
	resolv := filepath.Join(dir, "resolv.conf")
	upstream := filepath.Join(dir, "systemd-resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver 127.0.0.53\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upstream, []byte("nameserver ::1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverBoundDNSServer(resolv, upstream); err == nil || !strings.Contains(err.Error(), "specify -dns-server IP:port") {
		t.Fatalf("missing resolver error = %v", err)
	}
}

func TestBoundSystemDialerUsesExplicitDNSForDomainDial(t *testing.T) {
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := dns.Close(); err != nil {
			t.Errorf("close fake DNS listener: %v", err)
		}
	}()
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, peer, readErr := dns.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			query := buffer[:n]
			response, ok := answerDNSQuery(query)
			if ok {
				_, _ = dns.WriteTo(response, peer)
			}
		}
	}()

	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := target.Close(); err != nil {
			t.Errorf("close local target: %v", err)
		}
	}()
	accepted := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := target.Accept()
		if acceptErr == nil {
			_ = conn.Close()
			accepted <- struct{}{}
		}
	}()

	dialer := &boundSystemDialer{name: "lo", dnsServer: dns.LocalAddr().String()}
	destination := xnet.TCPDestination(xnet.DomainAddress("fixture.example"), xnet.Port(target.Addr().(*net.TCPAddr).Port))
	conn, err := dialer.Dial(context.Background(), nil, destination, nil)
	if err != nil {
		t.Fatalf("domain dial did not use configured bound DNS: %v", err)
	}
	_ = conn.Close()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("resolved domain did not connect to the local target")
	}
}

func answerDNSQuery(query []byte) ([]byte, bool) {
	if len(query) < 17 || query[4] != 0 || query[5] != 1 {
		return nil, false
	}
	questionEnd := 12
	for questionEnd < len(query) && query[questionEnd] != 0 {
		questionEnd += int(query[questionEnd]) + 1
	}
	questionEnd += 5 // root label plus QTYPE and QCLASS
	if questionEnd > len(query) || questionEnd < 4 {
		return nil, false
	}
	response := append([]byte(nil), query[:questionEnd]...)
	response[2], response[3] = 0x81, 0x80
	response[6], response[7] = 0, 0
	response[8], response[9], response[10], response[11] = 0, 0, 0, 0
	if query[questionEnd-4] == 0 && query[questionEnd-3] == 1 {
		response[7] = 1
		response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1)
	}
	return response, true
}

func TestBothLocalProxiesTransferWithBoundSystemDialer(t *testing.T) {
	previousResolver := net.DefaultResolver
	t.Cleanup(func() {
		net.DefaultResolver = previousResolver
		internet.UseAlternativeSystemDialer(nil)
	})
	if err := installInterfaceDialer("lo", "127.0.0.53:53"); err != nil {
		t.Fatal(err)
	}
	if net.DefaultResolver == previousResolver || !net.DefaultResolver.PreferGo || net.DefaultResolver.Dial == nil {
		t.Fatal("Xray localhost DNS did not get the mandatory bound resolver")
	}
	TestBothLocalProxiesTransfer(t)
}
