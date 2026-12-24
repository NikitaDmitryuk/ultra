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
	"github.com/NikitaDmitryuk/ultra/internal/exits"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
)

func TestReplacementPingTransactionGatesAndRollback(t *testing.T) {
	for _, tc := range []struct {
		name, fail string
		want       []string
	}{
		{"success", "", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "publish:0", "primary-after-bootstrap", "release"}},
		{"uncertain stage", "stage:0", []string{"stage:0", "stop-stage:0", "disable:0", "release"}},
		{"snapshot changed after drain", "verify:1", []string{"stage:0", "verify:1", "stop-stage:0", "disable:0", "release"}},
		{"uncertain update", "update:1", []string{"stage:0", "verify:1", "update:1", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"unverified exit", "probe:1", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"snapshot changed before publish", "verify:2", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"uncertain publication", "publish:0", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "publish:0", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"post-publication primary failed", "primary-after-bootstrap", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "publish:0", "primary-after-bootstrap", "stop-stage:0", "disable:0", "rollback:1", "release"}},
		{"uncertain commit release", "release", []string{"stage:0", "verify:1", "update:1", "probe:0", "probe:1", "verify:2", "publish:0", "primary-after-bootstrap", "release"}},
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
			state := t.TempDir()
			err := finishReplacementPingTransaction(context.Background(), rollout, state,
				func(context.Context) error { checks++; return invoke(fmt.Sprintf("verify:%d", checks)) },
				func(_ context.Context, mode string, index int) ([]byte, error) {
					if mode == "stage" || mode == "update" {
						if err := checkReplacementPingRecovery(state); err == nil {
							t.Fatalf("takeover admitted during %s", mode)
						}
					}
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
					return nil
				},
			)
			if (err == nil) != (tc.fail == "") {
				t.Fatalf("transaction error: %v", err)
			}
			if !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("calls = %v, want %v", calls, tc.want)
			}
			for _, file := range []string{"exit-ping-publication-confirmed.json", "exit-ping-completed.json"} {
				_, statErr := os.Stat(filepath.Join(state, file))
				want := tc.fail == "" || (tc.fail == "release" && file == "exit-ping-publication-confirmed.json")
				if (statErr == nil) != want {
					t.Fatalf("%s present=%v, want %v (error %v)", file, statErr == nil, want, statErr)
				}
			}
			if tc.fail == "release" {
				if err := checkReplacementPingRecovery(state); err == nil {
					t.Fatal("retry admitted after uncertain release")
				}
			}
			if tc.fail != "release" {
				if _, err := os.Stat(filepath.Join(state, "exit-ping-publication-pending.json")); !os.IsNotExist(err) {
					t.Fatalf("pending marker not removed: %v", err)
				}
			}
		})
	}
}

func TestReplacementPingCrashRecoveryBarrier(t *testing.T) {
	for _, name := range []string{"exit-ping-publication-pending.json", "exit-ping-publication-confirmed.json"} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			if err := checkReplacementPingRecovery(state); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, name), []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := checkReplacementPingRecovery(state); err == nil {
				t.Fatal("crash recovery admitted")
			}
		})
	}
}

func TestReplacementPingUncertainPublicationCleanupRetainsBarrier(t *testing.T) {
	state := t.TempDir()
	rollout := &replacementPingRollout{Binding: strings.Repeat("a", 64), Nodes: []replacementPingRoute{{}}}
	err := finishReplacementPingTransaction(context.Background(), rollout, state,
		func(context.Context) error { return nil },
		func(_ context.Context, mode string, _ int) ([]byte, error) {
			if mode == "publish" || mode == "disable" {
				return nil, errors.New("uncertain")
			}
			return nil, nil
		},
		func(context.Context) error { t.Fatal("release after unverified cleanup"); return nil },
		func() error { return nil },
	)
	if err == nil || checkReplacementPingRecovery(state) == nil {
		t.Fatal("uncertain cleanup did not retain recovery barrier", err)
	}
}

func TestReplacementPingEarlyUncertainCleanupRetainsBarrier(t *testing.T) {
	for _, tc := range []struct{ fail, cleanup string }{{"stage", "stop-stage"}, {"update", "rollback"}} {
		t.Run(tc.fail, func(t *testing.T) {
			state := t.TempDir()
			rollout := &replacementPingRollout{Binding: strings.Repeat("a", 64), Nodes: []replacementPingRoute{{Retained: true}}}
			err := finishReplacementPingTransaction(context.Background(), rollout, state,
				func(context.Context) error { return nil },
				func(_ context.Context, mode string, _ int) ([]byte, error) {
					if mode == tc.fail || mode == tc.cleanup {
						return nil, errors.New("uncertain")
					}
					return nil, nil
				},
				func(context.Context) error { t.Fatal("release after unverified cleanup"); return nil },
				func() error { return nil },
			)
			if err == nil || checkReplacementPingRecovery(state) == nil {
				t.Fatal("takeover admitted after uncertain cleanup", err)
			}
		})
	}
}

func TestReplacementCompletionAfterRelease(t *testing.T) {
	for _, releaseFails := range []bool{false, true} {
		var events []string
		steps := replacementSteps{
			Checkpoint:        func(stage string) error { events = append(events, stage); return nil },
			Observe:           func(context.Context) (replacementPrimary, error) { return replacementPrimary{}, nil },
			PrepareSSH:        func(context.Context, replacementTarget) error { return nil },
			PreparePrimarySSH: func(context.Context) error { return nil },
			Sessions:          func(context.Context, replacementTarget) error { return nil },
			PrimarySessions:   func(context.Context) error { return nil },
			Quiescent:         func(context.Context, replacementTarget) error { return nil },
			PrimaryQuiescent:  func(context.Context) error { return nil },
			Clean:             func(context.Context, replacementTarget, []exits.BootstrapEntry) error { return nil },
			RetireJournal:     func() error { return nil },
			Bootstrap:         func(context.Context) error { return nil },
			Finalize: func(_ context.Context, verify func() error) error {
				if err := verify(); err != nil {
					return err
				}
				events = append(events, "release")
				if releaseFails {
					return errors.New("release response lost")
				}
				return nil
			},
		}
		err := executeProductionReplacement(context.Background(), nil, replacementPrimary{}, steps)
		if (err != nil) != releaseFails {
			t.Fatalf("releaseFails=%v: %v", releaseFails, err)
		}
		joined := strings.Join(events, ",")
		if strings.Contains(joined, "completed") == releaseFails || (!releaseFails && !strings.HasSuffix(joined, "release,completed")) {
			t.Fatalf("releaseFails=%v stages/output: %s", releaseFails, joined)
		}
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
