package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func runManualUpdatePrepare(args []string, out io.Writer) error {
	return runManualUpdate(args, out, false)
}

func runManualUpdate(args []string, out io.Writer, apply bool) error {
	name := "manual-update-prepare"
	if apply {
		name = "manual-update-apply"
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(out)
	config := flags.String("config", "install.config", "canonical operator configuration")
	bundle := flags.String("bundle", "", "locally generated bundle directory")
	migrateRetiredSpec := flags.Bool(
		"migrate-retired-spec",
		false,
		"explicitly convert an already-XHTTP legacy spec while preserving rollback",
	)
	var confirmation string
	if apply {
		flags.StringVar(&confirmation, "confirm-revision", "", "exact release commit authorized for live activation")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *bundle == "" || flags.NArg() != 0 {
		return errors.New("--bundle is required; unexpected positional arguments are rejected")
	}
	release, err := readManualUpdateRelease(*bundle)
	if err != nil {
		return err
	}
	if apply && release.SourceKind == "worktree" {
		return errors.New("worktree snapshots are for preparation only; activation requires a committed revision")
	}
	if apply && confirmation != release.Commit {
		return errors.New("live activation requires --confirm-revision matching the bundle commit")
	}
	plan, err := installplan.LoadLifecycleConfig(*config)
	if err != nil {
		return err
	}
	if err = installplan.ValidatePlan(plan); err != nil {
		return err
	}
	if !plan.Database.Enabled || plan.Database.PrimaryHost == "" || !plan.Bot.Enabled ||
		plan.Automation == nil || plan.Automation.KnownHostsFile == "" {
		return errors.New("manual update requires a dedicated primary, an enabled bot and pinned SSH hosts")
	}
	if err = admitManualUpdateDirectSSH(plan, os.Executable, release.SSHDirectHelperSHA256); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	observed, err := observeReplacementPrimary(ctx, plan)
	if err != nil {
		return err
	}
	if err = validateUnchangedDatabaseSchema(observed, release.SchemaMax); err != nil {
		return err
	}
	routes, err := manualUpdateExitInventory(plan, observed)
	if err != nil {
		return err
	}
	hosts, err := manualUpdateHosts(plan, routes)
	if err != nil {
		return err
	}
	architectures := make([]string, len(hosts))
	for i, host := range hosts {
		raw, err := host.call(ctx, plan, []string{"uname", "-m"}, nil, false)
		if err != nil {
			return fmt.Errorf("%s %d SSH admission: %w", host.role, i+1, err)
		}
		switch strings.TrimSpace(string(raw)) {
		case "x86_64":
			architectures[i] = "amd64"
		case "aarch64":
			architectures[i] = "arm64"
		default:
			return fmt.Errorf("%s %d has unsupported architecture", host.role, i+1)
		}
	}
	prepare := func(ctx context.Context, i int, host manualUpdateHost) error {
		role := "exit"
		if host.role == "bridge" {
			role = "bridge"
		}
		manifest, files, err := readManualUpdateStage(*bundle, architectures[i], role, release)
		if err != nil {
			return fmt.Errorf("%s %d bundle admission: %w", host.role, i+1, err)
		}
		call := func(ctx context.Context, args []string, body []byte, mutate bool) ([]byte, error) {
			return host.call(ctx, plan, args, body, mutate)
		}
		var required, largestBinary int
		for name, data := range files {
			required += len(data)
			if name != "activate.py" {
				largestBinary = max(largestBinary, len(data))
			}
		}
		if _, err := call(ctx, []string{"python3", "-c", manualUpdateDiskCheck,
			role, strconv.Itoa(required), strconv.Itoa(largestBinary)}, nil, false); err != nil {
			return fmt.Errorf("%s %d disk admission: %w", host.role, i+1, err)
		}
		if err := stageManualUpdate(ctx, call, manifest, files); err != nil {
			return fmt.Errorf("%s %d upload: %w", host.role, i+1, err)
		}
		path := "/var/lib/ultra-update/" + release.Commit
		identity, err := json.Marshal(manualUpdatePrepareIdentity{
			Role: role, UUID: host.route.TunnelUUID, Port: host.route.Port,
			MigrateRetiredSpec: *migrateRetiredSpec,
		})
		if err != nil {
			return err
		}
		raw, err := call(ctx, []string{"python3", path + "/activate.py", "--stage", path, "prepare"}, identity, true)
		if err != nil {
			return fmt.Errorf("%s %d prepare: %w", host.role, i+1, err)
		}
		var prepared struct {
			Phase    string               `json:"phase"`
			Manifest manualUpdateManifest `json:"manifest"`
		}
		if json.Unmarshal(raw, &prepared) != nil ||
			(prepared.Phase != "prepared" && prepared.Phase != "activated") ||
			prepared.Manifest.ID != release.Commit || prepared.Manifest.Role != role {
			return fmt.Errorf("%s %d prepare not confirmed", host.role, i+1)
		}
		if _, err := fmt.Fprintf(out, "%s %d %s (%s)\n", host.role, i+1, prepared.Phase, architectures[i]); err != nil {
			return fmt.Errorf("write prepare status: %w", err)
		}
		return nil
	}
	if apply {
		return applyManualUpdate(ctx, out, plan, release, observed, routes, hosts, prepare)
	}
	for i, host := range hosts {
		if err := prepare(ctx, i, host); err != nil {
			return err
		}
	}
	return nil
}

type manualUpdatePrepareIdentity struct {
	Role               string `json:"role"`
	UUID               string `json:"uuid,omitempty"`
	Port               int    `json:"port,omitempty"`
	MigrateRetiredSpec bool   `json:"migrate_retired_spec,omitempty"`
}

const manualUpdateDiskCheck = `import shutil,stat,sys
from pathlib import Path
role=sys.argv[1]
candidate,largest=map(int,sys.argv[2:])
stage=Path("/var/lib/ultra-update")
if not stage.exists():stage=stage.parent
binary=Path("/usr/local/bin")
sizes=[]
for name in (("ultra-relay","ultra-bot") if role=="bridge" else ("ultra-relay",)):
 info=(binary/name).lstat()
 if not stat.S_ISREG(info.st_mode):raise SystemExit("existing binary must be regular")
 sizes.append(info.st_size)
stage_need=candidate+sum(sizes)+(1<<20)
switch_need=candidate+max(largest,*sizes)
if stage.stat().st_dev==binary.stat().st_dev:
 stage_need+=switch_need
 switch_need=0
if shutil.disk_usage(stage).free < stage_need or shutil.disk_usage(binary).free < switch_need:
 raise SystemExit("insufficient free disk for candidate and rollback")
`
