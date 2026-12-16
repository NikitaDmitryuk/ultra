package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func runManualUpdateInventory(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("manual-update-inventory", flag.ContinueOnError)
	flags.SetOutput(out)
	config := flags.String("config", "install.config", "canonical operator configuration")
	release := flags.String("release", "", "optional local manual-update release.json for schema admission")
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
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	observed, err := observeReplacementPrimary(ctx, plan)
	if err != nil {
		return err
	}
	if *release != "" {
		raw, err := os.ReadFile(*release)
		if err != nil {
			return err
		}
		var metadata struct {
			SchemaMax int `json:"database_schema_max"`
		}
		if err := json.Unmarshal(raw, &metadata); err != nil {
			return err
		}
		if err := validateUnchangedDatabaseSchema(observed, metadata.SchemaMax); err != nil {
			return err
		}
	}
	nodes, err := manualUpdateExitInventory(plan, observed)
	if err != nil {
		return err
	}
	var retained int
	for _, node := range nodes {
		if node.Retained {
			retained++
		}
	}
	_, err = fmt.Fprintf(out, "bridge=1 bot=%t enabled_exits=%d static_exits=%d managed_exits=%d\n",
		plan.Bot.Enabled, len(nodes), len(nodes)-retained, retained)
	return err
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
