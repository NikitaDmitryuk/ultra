// Command ultra-relay runs the routing core in-process and serves one spec-defined role (bridge or exit).
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/xtls/xray-core/core"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/exitping"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
	"github.com/NikitaDmitryuk/ultra/internal/loglevel"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"

	_ "github.com/xtls/xray-core/main/distro/all"
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
)

const bridgeCheckpointReceipt = "ultra-relay: final bridge checkpoint complete (manual-update-v1)"

func main() {
	proxy.RunValidationHelper()
	capabilities := flag.Bool("capabilities", false, "print supported durable-state capabilities and exit")
	// A managed unit requires this named capability. Older binaries reject the
	// unknown flag rather than silently recalculating independent exit quotas.
	flag.Bool("require-provider-pool-quota", false, "require provider-pool-quota-v1 compatible binary")
	staticBudgetsOnly := flag.Bool("ensure-static-budgets", false, "initialize explicit static exit budgets without resetting usage")
	staticBudgetsFile := flag.String("static-budgets-file", "", "private static node budget JSON array")
	monitorAdmin := flag.Int64("monitor-admin-telegram-id", 0, "explicit initial admin id for first installation")
	monitorOnly := flag.Bool("ensure-monitor-access", false, "ensure dedicated metered monitoring access and write private profile")
	monitorOutput := flag.String("monitor-profile-output", "", "private monitoring profile path")
	monitorChat := flag.String("monitor-chat-output", "", "private notification recipient path")
	monitorTargets := flag.String("monitor-targets", "https://www.cloudflare.com/cdn-cgi/trace", "comma-separated allowed HTTPS probe URLs")
	transportPath := flag.String("transport-spec", "", "isolated experimental transport spec (no database or workers)")
	checkOnly := flag.Bool("check", false, "validate spec and certificate without starting services")
	runtimeState := flag.String("runtime-state", "/var/lib/ultra-relay/runtime.db", "private durable relay state and traffic journal")
	cacheOnly := flag.Bool("cache-only", false, "emergency bridge startup from existing accounting state; no database or control workers")
	drainOnly := flag.Bool("drain-journal", false, "flush a stopped bridge's durable traffic journal to PostgreSQL and exit")
	specPath := flag.String("spec", "", "path to relay JSON spec (required)")
	adminToken := flag.String(
		"admin-token",
		os.Getenv("ULTRA_RELAY_ADMIN_TOKEN"),
		"Bearer token for Admin API on bridge (loopback only). If empty, Admin API is disabled",
	)
	defLog := strings.TrimSpace(os.Getenv("ULTRA_RELAY_LOG_LEVEL"))
	if defLog == "" {
		defLog = "info"
	}
	logLevelFlag := flag.String(
		"log-level",
		defLog,
		"slog level and embedded xray loglevel: debug, info, warning|warn, error, none; also ULTRA_RELAY_LOG_LEVEL",
	)
	flag.Parse()
	if *capabilities {
		fmt.Println(`["service-access-v1","provider-pool-quota-v1","lifecycle-gate-v1","manual-update-checkpoint-v1"]`)
		return
	}
	if *staticBudgetsOnly && (*monitorOnly || *cacheOnly || *drainOnly || *checkOnly || *transportPath != "") {
		fmt.Fprintln(os.Stderr, "static budget mode is exclusive")
		os.Exit(2)
	}
	if *monitorOnly && (*cacheOnly || *drainOnly || *checkOnly || *transportPath != "") {
		fmt.Fprintln(os.Stderr, "monitor access mode is exclusive")
		os.Exit(2)
	}
	if *cacheOnly && (*drainOnly || *checkOnly || *transportPath != "") {
		fmt.Fprintln(os.Stderr, "cache-only cannot be combined with drain-journal, check, or transport-spec")
		os.Exit(2)
	}

	slogLvl, xrayLogLevel, err := loglevel.ParseRelayLogLevel(*logLevelFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ultra-relay:", err)
		os.Exit(2)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slogLvl}))
	log.Info("ultra-relay starting", "log_level", *logLevelFlag, "xray_loglevel", xrayLogLevel)

	if *transportPath != "" {
		if *specPath != "" || *drainOnly {
			log.Error("spec and transport-spec are mutually exclusive")
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := runTransport(ctx, *transportPath, *checkOnly); err != nil {
			log.Error("transport failed", "err", err)
			os.Exit(1)
		}
		return
	}
	if *specPath == "" {
		log.Error("missing -spec")
		os.Exit(2)
	}
	spec, err := config.LoadSpec(*specPath)
	if err != nil {
		log.Error("load spec", "err", err)
		os.Exit(1)
	}
	if *staticBudgetsOnly {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := ensureStaticBudgets(ctx, spec, *staticBudgetsFile); err != nil {
			log.Error("static budget provisioning failed")
			os.Exit(1)
		}
		return
	}
	if *monitorOnly {
		if *cacheOnly || *drainOnly || *checkOnly {
			log.Error("monitor access mode is exclusive")
			os.Exit(2)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := ensureMonitorAccess(ctx, spec, *monitorOutput, *monitorChat, *monitorTargets, *monitorAdmin); err != nil {
			log.Error("monitor provisioning failed")
			os.Exit(1)
		}
		return
	}
	if *cacheOnly && spec.Role != config.RoleBridge {
		log.Error("cache-only requires a bridge spec")
		os.Exit(2)
	}
	if *drainOnly {
		if *checkOnly || spec.Role != config.RoleBridge {
			log.Error("drain-journal requires a bridge spec and cannot be combined with check")
			os.Exit(2)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := drainJournal(ctx, spec, *runtimeState); err != nil {
			log.Error(
				"journal drain failed; keep relay stopped and retain the journal",
				"deadline_exceeded",
				errors.Is(err, context.DeadlineExceeded),
			)
			os.Exit(1)
		}
		log.Info("journal drained and committed; retain the state file for compatible upgrades")
		return
	}

	if *checkOnly {
		if spec.Role == config.RoleBridge && spec.SplitRoutingEnabled() {
			if err := os.Setenv("XRAY_LOCATION_ASSET", spec.GeoAssetsDir); err != nil {
				log.Error("set XRAY_LOCATION_ASSET", "err", err)
				os.Exit(1)
			}
		}
		var data []byte
		if spec.Role == config.RoleBridge {
			data, err = config.BuildBridgeXRayJSON(spec, nil, nil, "", xrayLogLevel)
		} else {
			data, err = config.BuildExitXRayJSON(spec, xrayLogLevel)
		}
		if err == nil {
			_, err = core.LoadConfig("json", bytes.NewReader(data))
		}
		if err != nil {
			log.Error("Xray configuration validation failed")
			os.Exit(1)
		}
		return
	}

	runner := new(proxy.Runner)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var exitLandingServer *http.Server
	var exitLandingDone chan error
	var exitAdmissionServer *http.Server
	var exitAdmissionDone chan error

	switch spec.Role {
	case config.RoleBridge:
		checkpointed := false
		if err := runBridge(ctx, spec, *specPath, *runtimeState, *adminToken, runner, xrayLogLevel, log, bridgeOptions{CacheOnly: *cacheOnly, checkpointed: &checkpointed}); err != nil {
			log.Error("bridge stopped", "err", err)
			os.Exit(1)
		}
		if checkpointed && ctx.Err() != nil && os.Getenv("INVOCATION_ID") != "" {
			// Always emit to systemd's stderr stream, even with logging disabled.
			if _, err := fmt.Fprintln(os.Stderr, bridgeCheckpointReceipt); err != nil {
				os.Exit(1)
			}
		}
		return

	case config.RoleExit:
		landingServer, landingListener, landingErr := makeLandingServer(spec.VLESSPort + 2)
		if landingErr != nil {
			log.Error("landing listener unavailable")
			os.Exit(1)
		}
		exitLandingServer = landingServer
		exitLandingDone = make(chan error, 1)
		go func() {
			err := landingServer.Serve(landingListener)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("landing listener failed", "code", "landing_listener_failed")
				stop()
			}
			exitLandingDone <- err
		}()
		pingPort := 0
		if spec.ExitPing {
			responder, pingErr := exitping.Start()
			if pingErr != nil {
				log.Warn("exit ping unavailable; synthetic destination remains blocked")
			} else {
				defer func() { _ = responder.Close() }()
				pingPort = responder.Port()
			}
		}
		b, err := config.BuildExitXRayJSONWithPingPort(spec, xrayLogLevel, pingPort)
		if err != nil {
			log.Error("build exit config", "err", err)
			os.Exit(1)
		}
		if err := runner.StartJSON(b); err != nil {
			log.Error("start xray", "err", err)
			os.Exit(1)
		}
		_, admissionServer, admissionListener, admissionErr := makeXHTTPAdmission(spec)
		if admissionErr != nil {
			log.Error("XHTTP admission listener unavailable")
			_ = runner.Close()
			_ = landingServer.Close()
			os.Exit(1)
		}
		if admissionServer != nil {
			exitAdmissionServer = admissionServer
			exitAdmissionDone = make(chan error, 1)
			go func() {
				err := admissionServer.Serve(admissionListener)
				if err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Error("XHTTP admission listener failed", "code", "xhttp_admission_listener_failed")
					stop()
				}
				exitAdmissionDone <- err
			}()
		}
		log.Info("exit node xray started")

	default:
		log.Error("unknown role", "role", spec.Role)
		os.Exit(1)
	}

	<-ctx.Done()
	if exitAdmissionServer != nil {
		_ = exitAdmissionServer.Close()
		if err := <-exitAdmissionDone; err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("XHTTP admission listener shutdown failed", "code", "xhttp_admission_listener_shutdown_failed")
		}
	}
	if exitLandingServer != nil {
		_ = exitLandingServer.Close()
		if err := <-exitLandingDone; err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("landing listener shutdown failed", "code", "landing_listener_shutdown_failed")
		}
	}
	log.Info("shutting down")
	if err := closeExitRunner(runner); err != nil {
		log.Error("exit stopped", "err", err)
		os.Exit(1)
	}
}

func closeExitRunner(runner interface{ Close() error }) error {
	if err := runner.Close(); err != nil {
		return fmt.Errorf("close exit runner: %w", err)
	}
	return nil
}

func applyEffectiveUserExits(users []auth.User, enabled []exits.Node, activeID string, health map[string]exits.Health) []auth.User {
	if len(users) == 0 {
		return users
	}
	out := append([]auth.User(nil), users...)
	for i := range out {
		out[i].EffectiveExitID = out[i].SelectExit(enabled, activeID, health)
	}
	return out
}
