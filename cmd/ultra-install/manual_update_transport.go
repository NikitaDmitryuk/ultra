package main

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

type manualUpdateHost struct {
	role, address, identity, operationID string
	route                                replacementPingRoute
}

func manualUpdateHosts(plan *installplan.InstallPlan, routes []replacementPingRoute) ([]manualUpdateHost, error) {
	hosts := make([]manualUpdateHost, 0, len(routes)+1)
	for _, route := range routes {
		if route.Retained {
			hosts = append(hosts, manualUpdateHost{
				role: "managed exit", address: route.Address, operationID: route.OperationID, route: route,
			})
			continue
		}
		var matches int
		for _, node := range plan.Exits {
			dial := node.DialAddr
			if dial == "" {
				dial = node.SSHHost
			}
			if dial == route.Address && (node.Port == 0 || node.Port == route.Port) {
				hosts = append(hosts, manualUpdateHost{
					role: "exit", address: node.SSHHost, identity: plan.ExitSSHIdentity(node), route: route,
				})
				matches++
			}
		}
		if matches != 1 {
			return nil, errors.New("static exit has ambiguous SSH identity")
		}
	}
	hosts = append(hosts, manualUpdateHost{
		role: "bridge", address: plan.Bridge.SSHHost, identity: plan.BridgeSSHIdentity(),
	})
	for i, host := range hosts {
		if host.address == "" || samePreservedPrimaryHost(host.address, plan.Database.PrimaryHost) ||
			(host.operationID == "" && host.identity == "") {
			return nil, errors.New("unsafe or duplicate SSH destination")
		}
		for _, prior := range hosts[:i] {
			if samePreservedPrimaryHost(prior.address, host.address) {
				return nil, errors.New("unsafe or duplicate SSH destination")
			}
		}
	}
	return hosts, nil
}

func (host manualUpdateHost) call(
	ctx context.Context, plan *installplan.InstallPlan, command []string, input []byte, mutate bool,
) ([]byte, error) {
	remote := strings.Join(quoteRetainedArgs(command), " ")
	execute := runRetainedReadOnlySSH
	profile := "probe"
	if mutate {
		execute = runRetainedMutationSSH
		profile = "mutate"
	}
	if host.operationID != "" {
		fallback, err := readRebuildInput(plan.Automation.KnownHostsFile, false)
		if err != nil || len(fallback) > 32<<10 {
			return nil, errors.New("operator SSH pins unavailable for managed exit")
		}
		args := retainedSSH(plan, plan.Bridge.SSHHost, plan.BridgeSSHIdentity(), false, true, profile)
		args = append(args, strings.Join(quoteRetainedArgs([]string{
			"python3", "-c", manualUpdateManagedSSH, host.address, host.operationID, remote, string(fallback),
		}), " "))
		return execute(ctx, host.role, args, input, nil)
	}
	args := retainedSSH(plan, host.address, host.identity, false, true, profile)
	return execute(ctx, host.role, append(args, remote), input, nil)
}

// Keep the provisioner's key on the bridge. Never fall back to accepting a
// new key or global known_hosts if the retained operation has lost its pins.
const manualUpdateManagedSSH = `import ipaddress,os,pwd,re,stat,subprocess,sys,tempfile
from pathlib import Path
address,operation,command,fallback=sys.argv[1:]
ipaddress.ip_address(address)
if not re.fullmatch(r"[a-fA-F0-9-]{36}",operation):raise ValueError("invalid operation")
relay=pwd.getpwnam("ultra-relay").pw_uid
key=Path("/etc/ultra-fleet/id_ed25519")
pins=Path("/var/lib/ultra-relay/vultr")/operation/"known_hosts"
def trusted_file(path):
 for parent in path.parents:
  info=parent.lstat()
  if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0,relay) or info.st_mode&0o022:
   raise ValueError("unsafe managed SSH path")
 info=path.lstat()
 if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0,relay) or info.st_mode&0o077:
  raise ValueError("unsafe managed SSH file")
def exact_pins(path):
 found=subprocess.run(["ssh-keygen","-F",address,"-f",str(path)],capture_output=True,timeout=5,text=True)
 lines=[line for line in found.stdout.splitlines() if not line.startswith("#") and line.strip()]
 entries=[line.split() for line in lines]
 if found.returncode or not entries or any(len(entry)<3 or not (entry[0] in (address,"["+address+"]:22") or entry[0].startswith("|1|")) for entry in entries):
  raise ValueError("host-bound pins required")
 return "\n".join(lines)+"\n"
trusted_file(key)
with tempfile.NamedTemporaryFile(mode="w+") as local_pins:
 if pins.exists() or pins.is_symlink():
  trusted_file(pins)
  selected=exact_pins(pins)
 else:
  local_pins.write(fallback);local_pins.flush()
  selected=exact_pins(local_pins.name)
 local_pins.seek(0);local_pins.truncate();local_pins.write(selected);local_pins.flush()
 argv=["ssh","-F","/dev/null","-T","-o","StrictHostKeyChecking=yes","-o","UpdateHostKeys=no",
       "-o","BatchMode=yes","-o","IdentitiesOnly=yes","-o","ControlMaster=no","-o","ConnectTimeout=6",
       "-o","ServerAliveInterval=5","-o","ServerAliveCountMax=2","-o","GlobalKnownHostsFile=/dev/null",
       "-o","UserKnownHostsFile="+local_pins.name,"-i",str(key),"root@"+address,command]
 sys.exit(subprocess.run(argv).returncode)
`

func manualUpdateEncodedProgram(program string) []string {
	return []string{"python3", "-c", "import base64;exec(base64.b64decode('" +
		base64.StdEncoding.EncodeToString([]byte(program)) + "'))"}
}
