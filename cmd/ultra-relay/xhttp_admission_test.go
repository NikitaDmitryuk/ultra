package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/google/uuid"
)

func TestExitXHTTPAdmissionUsesTunnelCredentialAndSharedWebsite(t *testing.T) {
	credential := uuid.New()
	payload := append([]byte{0}, credential[:]...)
	payload = append(payload, []byte("preserved payload")...)
	forwarded := make(chan http.Header, 1)
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(body, payload) || r.ProtoMajor != 2 || r.Host != "exit.example.com" {
			t.Errorf("unexpected upstream request: HTTP=%d host=%q body=%q err=%v", r.ProtoMajor, r.Host, body, err)
		}
		forwarded <- r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	backend.Config.Protocols = new(http.Protocols)
	backend.Config.Protocols.SetUnencryptedHTTP2(true)
	backend.Start()
	t.Cleanup(backend.Close)
	port := backend.Listener.Addr().(*net.TCPAddr).Port
	spec := &config.Spec{
		Role:          config.RoleExit,
		VLESSPort:     port - 1,
		SplithttpPath: "/connect",
		Exit:          config.ExitTunnelSpec{TunnelUUID: credential.String()},
	}
	_, server, listener, err := makeXHTTPAdmission(spec)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != http.ErrServerClosed {
			t.Errorf("server shutdown: %v", err)
		}
	})
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{Protocols: protocols}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	base := "http://" + listener.Addr().String()
	request := func(method string, body []byte, trusted bool) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, base+"/connect/"+strings.ReplaceAll(uuid.NewString(), "-", ""), bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "exit.example.com"
		if trusted {
			req.Header.Set("X-Ultra-Proxy", "1")
			req.Header.Set("X-Forwarded-For", "192.0.2.41")
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	unknown := uuid.New()
	for _, tc := range []struct {
		name, method string
		body         []byte
	}{
		{"wrong UUID", http.MethodPost, append([]byte{0}, unknown[:]...)},
		{"missing UUID", http.MethodPost, []byte{0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := request(tc.method, tc.body, false)
			body, err := io.ReadAll(response.Body)
			if closeErr := response.Body.Close(); closeErr != nil {
				t.Error(closeErr)
			}
			if err != nil || response.StatusCode != http.StatusOK || string(body) != config.LandingHTML() ||
				response.Header.Get("Content-Type") != "text/html; charset=utf-8" || response.Header.Get("Server") != "nginx" {
				t.Fatalf("fallback differs from shared website: status=%d headers=%v err=%v", response.StatusCode, response.Header, err)
			}
			select {
			case <-forwarded:
				t.Fatal("unauthorized request reached backend")
			default:
			}
		})
	}
	orphanCtx, cancelOrphan := context.WithCancel(context.Background())
	orphanID := strings.ReplaceAll(uuid.NewString(), "-", "")
	orphanRequest, err := http.NewRequestWithContext(orphanCtx, http.MethodGet, base+"/connect/"+orphanID, nil)
	if err != nil {
		t.Fatal(err)
	}
	orphanRequest.Host = "exit.example.com"
	orphanResult := make(chan error, 1)
	go func() {
		response, requestErr := client.Do(orphanRequest)
		if response != nil {
			_ = response.Body.Close()
		}
		orphanResult <- requestErr
	}()
	select {
	case requestErr := <-orphanResult:
		cancelOrphan()
		t.Fatalf("orphan GET returned before POST or client cancellation: %v", requestErr)
	case <-time.After(50 * time.Millisecond):
	}
	cancelOrphan()
	select {
	case requestErr := <-orphanResult:
		if requestErr == nil {
			t.Fatal("orphan GET returned a response after cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("orphan GET did not stop after client cancellation")
	}
	response := request(http.MethodPost, payload, true)
	if err := response.Body.Close(); err != nil {
		t.Error(err)
	}
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("valid credential rejected: status=%d", response.StatusCode)
	}
	header := <-forwarded
	if header.Get("X-Forwarded-For") != "192.0.2.41" || header.Get("X-Ultra-Proxy") != "1" {
		t.Fatalf("trusted forwarding lost: %v", header)
	}
	if listener.Addr().String() != net.JoinHostPort("127.0.0.1", strconv.Itoa(spec.VLESSPort+3)) {
		t.Fatal("admission listener is not on the reserved loopback port")
	}
}
