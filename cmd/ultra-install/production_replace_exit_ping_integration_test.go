package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
)

func TestReplacementPingTransactionGatesAndRollback(t *testing.T) {
	for _, tc := range []struct {
		name, fail string
		want       []string
	}{
		{"success", "", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "publish:0", "primary-after-bootstrap", "completed", "release"}},
		{"uncertain stage", "stage:0", []string{"stage:0", "stop-stage:0", "disable:0", "release"}},
		{"snapshot changed after drain", "verify:1", []string{"stage:0", "verify:1", "stop-stage:0", "disable:0", "release"}},
		{"uncertain update", "update:1", []string{"stage:0", "verify:1", "update:1", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"unverified exit", "probe:1", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"snapshot changed before publish", "verify:2", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"uncertain publication", "publish:0", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "publish:0", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"post-publication primary failed", "primary-after-bootstrap", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "publish:0", "primary-after-bootstrap", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"completion checkpoint failed", "completed", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "publish:0", "primary-after-bootstrap", "completed", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"uncertain commit release", "release", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "publish:0", "primary-after-bootstrap", "completed", "release"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := strings.Repeat("a", 64)
			rollout := &replacementPingRollout{Binding: binding, Nodes: []replacementPingRoute{{}, {Retained: true}}}
			var calls []string
			checks := 0
			invoke := func(call string) error {
				calls = append(calls, call)
				if call == tc.fail {
					return errors.New("injected uncertain outcome")
				}
				return nil
			}
			err := finishReplacementPingTransaction(context.Background(), rollout, t.TempDir(),
				func(context.Context) error { checks++; return invoke(fmt.Sprintf("verify:%d", checks)) },
				func(_ context.Context, mode string, index int) ([]byte, error) {
					if err := invoke(fmt.Sprintf("%s:%d", mode, index)); err != nil {
						return nil, err
					}
					return []byte(fmt.Sprintf(`{"binding":%q,"verified":true,"count":2}`, binding)), nil
				},
				func(context.Context) error { return invoke("release") },
				func() error {
					if err := invoke("primary-after-bootstrap"); err != nil {
						return err
					}
					return invoke("completed")
				},
			)
			if (err == nil) != (tc.fail == "") {
				t.Fatalf("transaction error: %v", err)
			}
			if !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("calls = %v, want %v", calls, tc.want)
			}
		})
	}
}

func TestReplacementPingSnapshotRejectsBindingChanges(t *testing.T) {
	expected := replacementPrimary{
		SystemIdentifier: "primary",
		DatabaseOID:      42,
		Migrations:       "fixture",
		PingRoutes:       []replacementPingRoute{{ID: "exit", OperationID: "op", InstanceID: "instance", Pin: "pin"}},
	}
	for _, field := range []string{"primary", "schema", "exit", "operation", "instance", "pin"} {
		t.Run(field, func(t *testing.T) {
			actual := expected
			actual.PingRoutes = append([]replacementPingRoute(nil), expected.PingRoutes...)
			switch field {
			case "primary":
				actual.SystemIdentifier = "other"
			case "schema":
				actual.Migrations = "other"
			case "exit":
				actual.PingRoutes[0].ID = "other"
			case "operation":
				actual.PingRoutes[0].OperationID = "other"
			case "instance":
				actual.PingRoutes[0].InstanceID = "other"
			case "pin":
				actual.PingRoutes[0].Pin = "other"
			}
			if err := stepsObserveReplacement(context.Background(), func(context.Context) (replacementPrimary, error) { return actual, nil }, expected); err == nil {
				t.Fatal("changed snapshot accepted")
			}
		})
	}
}

func TestReplacementPingIsolatedXrayCoverage(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	cert, keyfile := filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem")
	if err = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyfile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, transport := range []string{"splithttp"} {
		t.Run(string(transport), func(t *testing.T) {
			var hits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != config.ExitPingPath {
					t.Error("wrong path")
				}
				hits.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer target.Close()
			l, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			port := l.Addr().(*net.TCPAddr).Port
			_ = l.Close()
			spec := &config.Spec{
				Role:               config.RoleBridge,
				ListenAddress:      "127.0.0.1",
				PublicHost:         "127.0.0.1",
				VLESSPort:          port,
				DevMode:            true,
				ExitPing:           true,
				SplitRouting:       config.BoolPtr(true),
				RoutingMode:        config.RoutingModeRUDirect,
				GeoipDirectTags:    []string{},
				RuDirectTLDRegex:   config.BoolPtr(false),
				TunnelTLSProvision: config.TunnelTLSSelfSigned,
				SplithttpPath:      "/fixture",
				SplithttpHost:      "example.com",
				SplitHTTPTLS:       config.SplitHTTPTLSSpec{ServerName: "example.com"},
			}
			pin := sha256.Sum256(der)
			node := replacementPingRoute{
				ID:         "a6844f19-48ce-445a-bfda-3e8bfa108c18",
				Address:    "127.0.0.1",
				Port:       port,
				TunnelUUID: "de9cb0f8-6a24-4e4c-9b9c-a3bc75edc3ac",
				Pin:        hex.EncodeToString(pin[:]),
			}
			exit := *spec
			exit.Role = config.RoleExit
			exit.Exit = config.ExitTunnelSpec{TunnelUUID: node.TunnelUUID}
			exit.ExitCertPaths = config.CertPaths{CertFile: cert, KeyFile: keyfile}
			data, e := config.BuildExitXRayJSONWithPingPort(&exit, "none", target.Listener.Addr().(*net.TCPAddr).Port)
			if e != nil {
				t.Fatal(e)
			}
			var relay proxy.Runner
			if e = relay.StartJSON(data); e != nil {
				t.Fatal(e)
			}
			defer func() { _ = relay.Close() }()
			if e = probeReplacementPing(context.Background(), spec, node); e != nil {
				t.Fatal(e)
			}
			if hits.Load() != 2 {
				t.Fatalf("selected exit received %d requests", hits.Load())
			}
			wrong := node
			wrong.TunnelUUID = "de9cb0f8-6a24-4e4c-9b9c-a3bc75edc3ad"
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if e = probeReplacementPing(ctx, spec, wrong); e == nil {
				t.Fatal("wrong exit identity passed coverage")
			}
			if hits.Load() != 2 {
				t.Fatal("wrong identity reached responder")
			}
		})
	}
}
