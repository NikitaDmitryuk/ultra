package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func runManualUpdateInventory(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("manual-update-inventory", flag.ContinueOnError)
	flags.SetOutput(out)
	config := flags.String("config", "install.config", "canonical operator configuration")
	release := flags.String("release", "", "optional local manual-update release.json for schema admission")
	schemaAudit := flags.Bool("schema-audit", false, "inspect active relay spec schema without printing values")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	plan, err := installplan.LoadLifecycleConfig(*config)
	if err != nil {
		return err
	}
	if err := installplan.ValidatePlan(plan); err != nil {
		return err
	}
	if !plan.Database.Enabled || plan.Database.PrimaryHost == "" ||
		plan.Automation == nil || plan.Automation.KnownHostsFile == "" {
		return errors.New("dedicated PostgreSQL primary and pinned SSH hosts are required")
	}
	var releaseMetadata *manualUpdateRelease
	if *release != "" {
		if filepath.Base(*release) != "release.json" {
			return errors.New("--release must name a manual-update release.json")
		}
		metadata, err := readManualUpdateRelease(filepath.Dir(*release))
		if err != nil {
			return err
		}
		releaseMetadata = &metadata
	}
	if err := admitManualUpdateInventorySSH(plan, os.Executable, releaseMetadata); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	observed, err := observeReplacementPrimary(ctx, plan)
	if err != nil {
		return err
	}
	if releaseMetadata != nil {
		if err := validateUnchangedDatabaseSchema(observed, releaseMetadata.SchemaMax); err != nil {
			return err
		}
	}
	nodes, err := manualUpdateExitInventory(plan, observed)
	if err != nil {
		return err
	}
	var audit []manualUpdateSchemaAudit
	if *schemaAudit {
		hosts, err := manualUpdateHosts(plan, nodes)
		if err != nil {
			return err
		}
		audit, err = readManualUpdateSchemaAudit(ctx, plan, hosts)
		if err != nil {
			return err
		}
	}
	var retained int
	for _, node := range nodes {
		if node.Retained {
			retained++
		}
	}
	_, err = fmt.Fprintf(out, "bridge=1 bot=%t enabled_exits=%d static_exits=%d managed_exits=%d\n",
		plan.Bot.Enabled, len(nodes), len(nodes)-retained, retained)
	for i, item := range audit {
		if err != nil {
			break
		}
		name := "bridge"
		if item.Role == "exit" {
			name = fmt.Sprintf("exit-%d", i+1)
		}
		_, err = fmt.Fprintf(out,
			"schema_audit node=%s schema=%d tunnel=%s rejected=%s identity_fields=%s\n",
			name, item.SchemaVersion, item.TunnelCategory,
			strings.Join(item.RetiredFields, ","), strings.Join(item.IdentityFields, ","))
	}
	return err
}

func admitManualUpdateInventorySSH(
	plan *installplan.InstallPlan,
	executable func() (string, error),
	release *manualUpdateRelease,
) error {
	if plan.SSH.ManualUpdateDirectInterface == "" && plan.SSH.ManualUpdateDirectSource == "" {
		return nil
	}
	if release == nil {
		return errors.New("direct SSH inventory requires --release with a helper checksum")
	}
	return admitManualUpdateDirectSSH(plan, executable, release.SSHDirectHelperSHA256)
}

func manualUpdateExitInventory(plan *installplan.InstallPlan, observed replacementPrimary) ([]replacementPingRoute, error) {
	if len(observed.PingRoutes) == 0 {
		return nil, errors.New("no enabled exits in the primary snapshot")
	}
	nodes, err := classifyLiveExitRoutes(plan, observed.PingRoutes)
	if err != nil {
		return nil, err
	}
	for _, node := range nodes {
		if !node.Retained && node.OperationID != "" {
			return nil, errors.New("exit appears in both the static configuration and managed registry")
		}
	}
	for _, configured := range plan.Exits {
		address := configured.DialAddr
		if address == "" {
			address = configured.SSHHost
		}
		found := false
		for _, node := range nodes {
			if node.Address != address || (configured.Port != 0 && node.Port != configured.Port) {
				continue
			}
			if configured.Enabled != nil && !*configured.Enabled {
				return nil, errors.New("disabled configured exit is still enabled in PostgreSQL")
			}
			found = configured.TunnelUUID == "" || node.TunnelUUID == configured.TunnelUUID
			break
		}
		if !found && (configured.Enabled == nil || *configured.Enabled) {
			return nil, errors.New("enabled configured exit is missing or changed in PostgreSQL")
		}
	}
	return nodes, nil
}
