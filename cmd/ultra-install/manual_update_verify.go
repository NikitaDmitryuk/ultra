package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

// manualUpdateTrafficVerifier checks freshly observed traffic after each node
// activation. The bridge remains the sole probe vantage point so the result
// covers the actual bridge-to-exit tunnel used by Happ clients.
func manualUpdateTrafficVerifier(
	plan *installplan.InstallPlan,
	bridge manualUpdateHost,
	routes []replacementPingRoute,
	stagedInstaller string,
) func(context.Context, manualUpdateTarget) error {
	return manualUpdateTrafficVerifierWithCall(routes, func(ctx context.Context, command []string, input []byte) ([]byte, error) {
		return bridge.call(ctx, plan, command, input, false)
	}, stagedInstaller)
}

// manualUpdateBaselineVerifier proves the currently serving bridge and every
// configured exit can still carry payload before reserving topology. It does
// not require Happ ping to work, so it can repair the exact issue the rollout
// is intended to fix.
func manualUpdateBaselineVerifier(
	plan *installplan.InstallPlan,
	bridge manualUpdateHost,
	routes []replacementPingRoute,
	stagedInstaller string,
) func(context.Context) error {
	return func(ctx context.Context) error {
		return manualUpdateBaselineVerifierWithCall(ctx, routes, stagedInstaller, func(command []string) ([]byte, error) {
			return bridge.call(ctx, plan, command, nil, false)
		})
	}
}

func manualUpdateBaselineVerifierWithCall(
	ctx context.Context,
	routes []replacementPingRoute,
	stagedInstaller string,
	call func([]string) ([]byte, error),
) error {
	if !validManualUpdateStagedInstaller(stagedInstaller) {
		return errors.New("manual update staged verifier unavailable")
	}
	if _, err := call([]string{stagedInstaller, "release-probe"}); err != nil {
		return fmt.Errorf("baseline bridge readiness failed: %w", err)
	}
	if _, err := call([]string{"systemctl", "is-active", "--quiet", "ultra-bot.service"}); err != nil {
		return fmt.Errorf("baseline bot readiness failed: %w", err)
	}
	clock, err := call([]string{"date", "+%s%N"})
	if err != nil {
		return fmt.Errorf("read bridge clock for baseline probe: %w", err)
	}
	since, err := strconv.ParseInt(strings.TrimSpace(string(clock)), 10, 64)
	if err != nil || since <= 0 {
		return errors.New("bridge clock returned invalid timestamp")
	}
	for _, route := range routes {
		if _, err = call([]string{stagedInstaller, "release-probe", "--exit-id", route.ID, "--since-nanos", strconv.FormatInt(since, 10)}); err != nil {
			return fmt.Errorf("baseline exit payload probe failed for %s: %w", route.ID, err)
		}
	}
	return nil
}

// manualUpdateAlternativeVerifier proves that at least one other exit is
// currently carrying payload before a node is stopped. It intentionally uses
// the existing baseline payload probe: old releases may lack Happ exit ping.
func manualUpdateAlternativeVerifier(
	plan *installplan.InstallPlan,
	bridge manualUpdateHost,
	routes []replacementPingRoute,
	stagedInstaller string,
) func(context.Context, manualUpdateTarget) error {
	return manualUpdateAlternativeVerifierWithCall(routes, stagedInstaller,
		func(ctx context.Context, command []string) ([]byte, error) {
			return bridge.call(ctx, plan, command, nil, false)
		})
}

func manualUpdateAlternativeVerifierWithCall(
	routes []replacementPingRoute,
	stagedInstaller string,
	call func(context.Context, []string) ([]byte, error),
) func(context.Context, manualUpdateTarget) error {
	// Keep the gate bound to the prepared inventory even if a caller reuses
	// or mutates its routes slice after constructing the verifier.
	routes = append([]replacementPingRoute(nil), routes...)
	return func(ctx context.Context, target manualUpdateTarget) error {
		known := false
		for _, route := range routes {
			known = known || route.ID == target.ID
		}
		if target.Role != "exit" || !known {
			return errors.New("manual update alternative target invalid")
		}
		var failures error
		for _, route := range routes {
			if route.ID == target.ID {
				continue
			}
			err := manualUpdateBaselineVerifierWithCall(ctx, []replacementPingRoute{route}, stagedInstaller,
				func(command []string) ([]byte, error) { return call(ctx, command) })
			if err == nil {
				return nil
			}
			failures = errors.Join(failures, err)
			if ctx.Err() != nil {
				break
			}
		}
		return errors.Join(errors.New("no healthy alternative exit"), failures)
	}
}

func manualUpdateTrafficVerifierWithCall(
	routes []replacementPingRoute,
	call func(context.Context, []string, []byte) ([]byte, error),
	stagedInstaller string,
) func(context.Context, manualUpdateTarget) error {
	byID := make(map[string]replacementPingRoute, len(routes))
	for _, route := range routes {
		byID[route.ID] = route
	}
	return func(ctx context.Context, target manualUpdateTarget) error {
		if !validManualUpdateStagedInstaller(stagedInstaller) {
			return errors.New("manual update staged verifier unavailable")
		}
		selected := routes
		if target.Role == "exit" {
			route, ok := byID[target.ID]
			if !ok {
				return errors.New("manual update traffic route missing")
			}
			selected = []replacementPingRoute{route}
		} else if target.Role != "bridge" {
			return errors.New("manual update traffic target invalid")
		}

		// The timestamp is read from the bridge itself to avoid relying on
		// workstation clock synchronization. release-probe waits for health
		// evidence at or after this instant for the exact exit ID.
		clock, err := call(ctx, []string{"date", "+%s%N"}, nil)
		if err != nil {
			return fmt.Errorf("read bridge clock for traffic probe: %w", err)
		}
		since, err := strconv.ParseInt(strings.TrimSpace(string(clock)), 10, 64)
		if err != nil || since <= 0 {
			return errors.New("bridge clock returned invalid timestamp")
		}
		if target.Role == "bridge" {
			if _, err = call(ctx, []string{stagedInstaller, "release-probe"}, nil); err != nil {
				return fmt.Errorf("bridge readiness probe failed: %w", err)
			}
			if _, err = call(ctx, []string{"systemctl", "is-active", "--quiet", "ultra-bot.service"}, nil); err != nil {
				return fmt.Errorf("bridge bot readiness probe failed: %w", err)
			}
		}
		for _, route := range selected {
			if _, err = call(ctx, []string{
				stagedInstaller, "release-probe", "--exit-id", route.ID,
				"--since-nanos", strconv.FormatInt(since, 10),
			}, nil); err != nil {
				return fmt.Errorf("fresh exit payload probe failed for %s: %w", route.ID, err)
			}
			payload, marshalErr := json.Marshal(route)
			if marshalErr != nil {
				return errors.New("encode private Happ probe route")
			}
			probeArgs := []string{stagedInstaller, "manual-update-happ-probe"}
			if target.Role == "exit" {
				probeArgs = append(probeArgs, "--allow-unpublished", "--prepared-spec")
			}
			if _, err = call(ctx, probeArgs, payload); err != nil {
				return fmt.Errorf("happ exit ping probe failed for %s: %w", route.ID, err)
			}
		}
		return nil
	}
}

func validManualUpdateStagedInstaller(path string) bool {
	const prefix = "/var/lib/ultra-update/"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, "/ultra-install") {
		return false
	}
	commit := strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/ultra-install")
	return !strings.Contains(commit, "/") && manualUpdateCommit.MatchString(commit)
}

// runManualUpdateHappProbe is a local, root-only subcommand invoked on the
// bridge after activation. Route credentials arrive on stdin, never argv.
func runManualUpdateHappProbe(args []string) error {
	allowUnpublished := len(args) == 1 && args[0] == "--allow-unpublished"
	preparedSpec := len(args) == 2 && args[0] == "--allow-unpublished" && args[1] == "--prepared-spec"
	if os.Geteuid() != 0 || (len(args) != 0 && !allowUnpublished && !preparedSpec) {
		return errors.New("manual_update_happ_probe_invalid")
	}
	if preparedSpec {
		executable, err := os.Executable()
		if err != nil {
			return errors.New("manual_update_happ_prepared_spec_unavailable")
		}
		service, err := user.Lookup("ultra-relay")
		if err != nil {
			return errors.New("manual_update_happ_prepared_spec_unavailable")
		}
		serviceUID, err := strconv.ParseUint(service.Uid, 10, 32)
		if err != nil || serviceUID == 0 {
			return errors.New("manual_update_happ_prepared_spec_unavailable")
		}
		return runManualUpdateHappProbeForSpecWithMode(os.Stdin, os.Stdout, func(path string) (*config.Spec, error) {
			return loadPreparedManualUpdateProbeSpec(
				executable, path, "/usr/local/bin/ultra-relay", "/var/lib/ultra-update", 0, uint32(serviceUID),
			)
		}, true)
	}
	return runManualUpdateHappProbeForSpecWithMode(os.Stdin, os.Stdout, config.LoadSpec, allowUnpublished)
}

func runManualUpdateHappProbeForSpecWithMode(
	input io.Reader,
	output io.Writer,
	loadSpec func(string) (*config.Spec, error),
	allowUnpublished bool,
) error {
	return runManualUpdateHappProbeForSpecWithModeAndProbe(input, output, loadSpec, allowUnpublished, probeReplacementPing)
}

func runManualUpdateHappProbeForSpecWithModeAndProbe(
	input io.Reader,
	output io.Writer,
	loadSpec func(string) (*config.Spec, error),
	allowUnpublished bool,
	probe func(context.Context, *config.Spec, replacementPingRoute) error,
) error {
	return runManualUpdateHappProbeWith(
		input,
		output,
		loadSpec,
		func(ctx context.Context, spec *config.Spec, route replacementPingRoute) error {
			if allowUnpublished {
				// This only affects the isolated candidate config. It does not write
				// the live spec or publish Happ metadata before bridge cutover.
				candidate := *spec
				candidate.ExitPing = true
				candidate.HappExitPing = true
				spec = &candidate
			}
			return probe(ctx, spec, route)
		},
		allowUnpublished,
	)
}

func runManualUpdateHappProbeWith(
	input io.Reader,
	output io.Writer,
	loadSpec func(string) (*config.Spec, error),
	probe func(context.Context, *config.Spec, replacementPingRoute) error,
	allowUnpublished bool,
) error {
	if input == nil || output == nil {
		return errors.New("manual_update_happ_probe_invalid")
	}
	raw, err := io.ReadAll(io.LimitReader(input, 65537))
	if err != nil || len(raw) == 0 || len(raw) > 65536 {
		return errors.New("manual_update_happ_probe_invalid")
	}
	var route replacementPingRoute
	if json.Unmarshal(raw, &route) != nil || route.ID == "" {
		return errors.New("manual_update_happ_probe_invalid")
	}
	spec, err := loadSpec("/etc/ultra-relay/spec.json")
	if err != nil || (!manualUpdateHappPolicyAvailable(spec) && !allowUnpublished) ||
		(allowUnpublished && (spec == nil || spec.Role != config.RoleBridge || spec.HappProviderID == "")) {
		return errors.New("manual_update_happ_policy_unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if spec.GeoAssetsDir != "" {
		// The isolated tunnel builder uses the same geo database as the live
		// bridge runtime; no live listener or user credential is touched.
		if err = os.Setenv("XRAY_LOCATION_ASSET", spec.GeoAssetsDir); err != nil {
			return errors.New("manual_update_happ_probe_failed")
		}
	}
	if err = probe(ctx, spec, route); err != nil {
		return errors.New("manual_update_happ_probe_failed")
	}
	_, err = fmt.Fprintln(output, `{"verified":true,"mode":"happ-exit-ping"}`)
	return err
}

func manualUpdateHappPolicyAvailable(spec *config.Spec) bool {
	return spec != nil && spec.Role == config.RoleBridge && spec.ExitPing && spec.HappExitPing && spec.HappProviderID != ""
}
