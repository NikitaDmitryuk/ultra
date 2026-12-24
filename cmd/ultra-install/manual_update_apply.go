package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
	"github.com/google/uuid"
)

func applyManualUpdate(
	ctx context.Context,
	out io.Writer,
	plan *installplan.InstallPlan,
	release manualUpdateRelease,
	before replacementPrimary,
	routes []replacementPingRoute,
	hosts []manualUpdateHost,
	prepare func(context.Context, int, manualUpdateHost) error,
) error {
	fleet := make([]manualUpdateTarget, len(hosts))
	indices := make(map[string]int, len(hosts))
	for i, route := range routes {
		fleet[i] = manualUpdateTarget{ID: route.ID, Role: "exit"}
		indices[route.ID] = i
	}
	bridge := hosts[len(hosts)-1]
	fleet[len(fleet)-1] = manualUpdateTarget{ID: "bridge", Role: "bridge"}
	indices["bridge"] = len(fleet) - 1
	probePath := "/var/lib/ultra-update/" + release.Commit + "/ultra-install"
	verify := manualUpdateTrafficVerifier(plan, bridge, routes, probePath)
	baseline := manualUpdateBaselineVerifier(plan, bridge, routes, probePath)
	reservation := uuid.NewString()
	if _, err := fmt.Fprintf(out, "manual-update revision=%s reservation=%s\n", release.Commit, reservation); err != nil {
		return fmt.Errorf("write manual update status: %w", err)
	}
	worker := func(ctx context.Context, target manualUpdateTarget, action string) ([]byte, error) {
		path := "/var/lib/ultra-update/" + release.Commit
		return hosts[indices[target.ID]].call(ctx, plan,
			[]string{"python3", path + "/activate.py", "--stage", path, action},
			nil, action != "status",
		)
	}
	read := func(ctx context.Context, target manualUpdateTarget) (manualUpdateNodeState, error) {
		raw, err := worker(ctx, target, "status")
		if err != nil {
			return "", err
		}
		var receipt struct {
			Phase              manualUpdateNodeState `json:"phase"`
			Manifest           manualUpdateManifest  `json:"manifest"`
			CheckpointProtocol string                `json:"checkpoint_protocol"`
		}
		if json.Unmarshal(raw, &receipt) != nil || receipt.Manifest.ID != release.Commit || receipt.Manifest.Role != target.Role {
			return "", errors.New("unverified node status")
		}
		if target.Role == "bridge" && receipt.Phase == manualUpdateStateActivated &&
			receipt.CheckpointProtocol != "manual-update-checkpoint-v1" {
			return "", errors.New("bridge activation lacks verified checkpoint protocol")
		}
		return receipt.Phase, nil
	}
	lifecycle := func(ctx context.Context, phase string) error {
		_, err := bridge.call(ctx, plan, []string{"python3", "-c", manualUpdateLifecycleProgram, reservation, phase}, nil, true)
		return err
	}
	ops := manualUpdateSequenceOps{
		Prepare: func(ctx context.Context, target manualUpdateTarget) error {
			i := indices[target.ID]
			return prepare(ctx, i, hosts[i])
		},
		AcquireVerifiedFence: func(ctx context.Context) (func() error, error) {
			// A broken baseline cannot demonstrate that the new release works.
			// Check the staged probe and existing routes before reserving topology.
			if err := baseline(ctx); err != nil {
				return nil, fmt.Errorf("pre-activation VPN baseline: %w", err)
			}
			if err := lifecycle(ctx, "applying"); err != nil {
				return nil, fmt.Errorf("reservation %s requires inspection: %w", reservation, err)
			}
			releaseFence := func() error {
				ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
				defer cancel()
				if err := lifecycle(ctx, "released"); err != nil {
					return fmt.Errorf("reservation %s: %w", reservation, err)
				}
				return nil
			}
			after, err := observeReplacementPrimary(ctx, plan)
			if err == nil && !reflect.DeepEqual(before, after) {
				err = errors.New("live primary identity, schema or exit topology changed after preparation")
			}
			if err != nil {
				return nil, errors.Join(err, releaseFence())
			}
			return releaseFence, nil
		},
		VerifyAlternative: manualUpdateAlternativeVerifier(plan, bridge, routes, probePath),
		Activate: func(ctx context.Context, target manualUpdateTarget) error {
			phase, err := read(ctx, target)
			if err != nil {
				return err
			}
			if phase == manualUpdateStateActivated {
				return nil
			}
			if phase != manualUpdateStatePrepared {
				return errors.New("node must be prepared before activation")
			}
			_, submitErr := worker(ctx, target, "activate")
			_, waitErr := waitManualUpdateNode(ctx, target, read)
			return errors.Join(submitErr, waitErr)
		},
		ReadState: read,
		Rollback: func(ctx context.Context, target manualUpdateTarget) error {
			_, submitErr := worker(ctx, target, "rollback")
			wait, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			for wait.Err() == nil {
				state, err := read(wait, target)
				if err == nil && state == manualUpdateStateRolledBack {
					return nil
				}
				_ = replacementPingPollPause(wait)
			}
			return errors.Join(submitErr, wait.Err())
		},
		VerifyTraffic: verify,
		VerifyRecovery: func(ctx context.Context, _ manualUpdateTarget) error {
			return baseline(ctx)
		},
	}
	return runManualUpdateSequence(ctx, fleet, ops)
}

func waitManualUpdateNode(
	ctx context.Context,
	target manualUpdateTarget,
	read func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error),
) (manualUpdateNodeState, error) {
	wait, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	for wait.Err() == nil {
		state, err := read(wait, target)
		if err == nil && (state == manualUpdateStateActivated || state == manualUpdateStateRolledBack) {
			return state, nil
		}
		_ = replacementPingPollPause(wait)
	}
	return "", wait.Err()
}

// Use the existing controller's topology reservation protocol without running
// the destructive replacement playbooks. Drain the Admin API mutation locks
// and verify the exact reservation before the first binary switch.
const manualUpdateLifecycleProgram = `import ipaddress,json,os,shlex,stat,subprocess,sys,urllib.request
from pathlib import Path
identity,phase=sys.argv[1:]
exe=Path("/opt/ultra-ansible/current/ultra-install").resolve(strict=True)
if exe.parent.parent!=Path("/opt/ultra-ansible/releases"):raise ValueError("unverified controller installer")
for path in [exe,*exe.parents]:
 mode=path.lstat()
 if mode.st_uid!=0 or mode.st_mode&0o022 or stat.S_ISLNK(mode.st_mode):raise ValueError("unsafe controller installer")
subprocess.run([str(exe),"ansible-lease","--id",identity,"--phase",phase],check=True,capture_output=True,timeout=25)
journal=Path("/var/lib/ultra-ansible/lifecycle.json")
info=journal.lstat()
if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077:raise ValueError("unsafe topology journal")
if json.loads(journal.read_text())!={"id":identity,"phase":phase}:raise ValueError("unverified topology reservation")
if phase=="applying":
 spec=json.loads(Path("/etc/ultra-relay/spec.json").read_text())
 addr=spec["admin_listen"]
 host,port=addr.rsplit(":",1)
 if not ipaddress.ip_address(host.strip("[]")).is_loopback or not 1<=int(port)<=65535:raise ValueError("unsafe admin address")
 token=None
 for line in Path("/etc/ultra-relay/environment").read_text().splitlines():
  key,sep,value=line.partition("=")
  if key=="ULTRA_RELAY_ADMIN_TOKEN" and sep:
   parts=shlex.split(value)
   if len(parts)==1:token=parts[0]
 if not token:raise ValueError("admin credentials unavailable")
 request=urllib.request.Request("http://"+addr+"/v1/deployment/drain",data=b"",headers={"Authorization":"Bearer "+token})
 with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request,timeout=20) as response:
  if json.loads(response.read(4096)).get("verified") is not True:raise ValueError("unverified topology drain")
`
