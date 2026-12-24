package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

type manualUpdateHost struct {
	role, address, identity, operationID string
	route                                replacementPingRoute
}

type managedAuditFailure string

func (e managedAuditFailure) Error() string { return string(e) }

func (host manualUpdateHost) callSchemaAudit(ctx context.Context, plan *installplan.InstallPlan, command []string) ([]byte, error) {
	if host.operationID == "" {
		return host.call(ctx, plan, command, nil, false)
	}
	fallback, err := readRebuildInput(plan.Automation.KnownHostsFile, false)
	if err != nil || len(fallback) > 32<<10 {
		return nil, managedAuditFailure("managed_preflight_failed")
	}
	remote := strings.Join(quoteRetainedArgs(command), " ")
	args := retainedSSH(plan, plan.Bridge.SSHHost, plan.BridgeSSHIdentity(), false, true, "probe")
	args = append(args, strings.Join(quoteRetainedArgs([]string{
		"python3", "-c", manualUpdateManagedAuditProgram(), host.address, host.operationID, remote, string(fallback),
	}), " "))
	raw, err := runRetainedReadOnlySSH(ctx, host.role, args, nil, nil)
	if err != nil {
		return nil, err
	}
	return parseManagedAuditResponse(raw)
}

func manualUpdateManagedAuditProgram() string {
	program := manualUpdateManagedSSH
	for _, change := range [][2]string{
		{"trusted_file(key)\n", "stage[0]=\"managed_key_trust_failed\"\ntrusted_file(key)\nstage[0]=\"managed_preflight_failed\"\n"},
		{" if pins.exists() or pins.is_symlink():", " stage[0]=\"managed_pins_trust_failed\"\n if pins.exists() or pins.is_symlink():"},
		{"  selected=exact_pins(pins)", "  source[0]=\"operation\"\n  stage[0]=\"managed_operation_pins_other_failed\"\n  selected=exact_pins(pins)"},
		{"  local_pins.write(fallback);local_pins.flush()", "  source[0]=\"fallback\"\n  stage[0]=\"managed_fallback_pins_prepare_failed\"\n  local_pins.write(fallback);local_pins.flush()\n  stage[0]=\"managed_fallback_pins_other_failed\""},
		{"  found=subprocess.run([\"ssh-keygen\"", "  stage[0]=\"managed_\"+source[0]+\"_pins_keygen_exception\"\n  found=subprocess.run([\"ssh-keygen\""},
		{"  if found.returncode not in (0,1) or (found.returncode==1 and found.stderr):", "  stage[0]=\"managed_\"+source[0]+\"_pins_keygen_nonzero\"\n  if found.returncode not in (0,1) or (found.returncode==1 and found.stderr):"},
		{"  lines=[line for line in found.stdout.splitlines()", "  stage[0]=\"managed_\"+source[0]+\"_pins_other_failed\"\n  lines=[line for line in found.stdout.splitlines()"},
		{"  if found.returncode==0 and (not entries or any(", "  stage[0]=\"managed_\"+source[0]+\"_pins_empty\" if not entries else \"managed_\"+source[0]+\"_pins_entry_rejected\"\n  if found.returncode==0 and (not entries or any("},
		{" if not groups or any(", " stage[0]=\"managed_\"+source[0]+\"_pins_empty\" if not groups else \"managed_\"+source[0]+\"_pins_entry_rejected\"\n if not groups or any("},
		{" local_pins.seek(0);local_pins.truncate()", " stage[0]=\"managed_preflight_failed\"\n local_pins.seek(0);local_pins.truncate()"},
	} {
		program = strings.Replace(program, change[0], change[1], 1)
	}
	program = strings.Replace(program, "sys.exit(subprocess.run(argv).returncode)", `stage[0]="managed_ssh_or_command_failed"
 proc=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
 try:
  data=proc.stdout.read(65537)
  if len(data)>65536:raise RuntimeError()
  if proc.wait():raise RuntimeError()
 finally:
  if proc.poll() is None:proc.kill();proc.wait()
  proc.stdout.close()
 print(json.dumps(["ok",base64.b64encode(data).decode("ascii")]))`, 1)
	return "import base64,json\nstage=['managed_preflight_failed']\nsource=['']\ndef run():\n " +
		strings.ReplaceAll(strings.TrimSuffix(program, "\n"), "\n", "\n ") +
		"\ntry:\n run()\nexcept Exception:\n print(json.dumps([stage[0]]))\n"
}

func parseManagedAuditResponse(raw []byte) ([]byte, error) {
	invalid := errors.New("invalid managed audit response")
	var fields []string
	dec := json.NewDecoder(bytes.NewReader(raw))
	if len(raw) > 90<<10 || dec.Decode(&fields) != nil || len(fields) == 0 {
		return nil, invalid
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil, invalid
	}
	switch fields[0] {
	case "managed_preflight_failed",
		"managed_key_trust_failed",
		"managed_pins_trust_failed",
		"managed_exact_pins_failed",
		"managed_ssh_or_command_failed",
		"managed_operation_pins_other_failed",
		"managed_operation_pins_keygen_exception",
		"managed_operation_pins_keygen_nonzero",
		"managed_operation_pins_empty",
		"managed_operation_pins_entry_rejected",
		"managed_fallback_pins_prepare_failed",
		"managed_fallback_pins_other_failed",
		"managed_fallback_pins_keygen_exception",
		"managed_fallback_pins_keygen_nonzero",
		"managed_fallback_pins_empty",
		"managed_fallback_pins_entry_rejected":
		if len(fields) == 1 {
			return nil, managedAuditFailure(fields[0])
		}
	case "ok":
		if len(fields) == 2 {
			data, err := base64.StdEncoding.Strict().DecodeString(fields[1])
			if err == nil && len(data) <= 65536 {
				return data, nil
			}
		}
	}
	return nil, invalid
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
` + sshPinProbeProgram + `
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
 groups=[]
 for host in (address,"["+address+"]:22"):
  found=subprocess.run(["ssh-keygen","-F",host,"-f",str(path)],capture_output=True,timeout=5,text=True)
  if found.returncode not in (0,1) or (found.returncode==1 and found.stderr):raise ValueError("host pin lookup failed")
  lines=[line for line in found.stdout.splitlines() if not line.startswith("#") and line.strip()]
  entries=[line.split() for line in lines]
  if len(entries)!=pin_probe(path,host) or (found.returncode==0)!=bool(entries):raise ValueError("host pin lookup failed")
  if found.returncode==1:
   if entries:raise ValueError("host pin lookup failed")
   continue
  if found.returncode==0 and (not entries or any(len(entry)<3 or not (entry[0]==host or entry[0].startswith("|1|")) for entry in entries)):
   raise ValueError("host-bound pins required")
  validate_pin_entries(lines)
  groups.append(entries)
 if not groups or any({tuple(e[1:3]) for e in group}!={tuple(e[1:3]) for e in groups[0]} for group in groups[1:]):
  raise ValueError("host-bound pins required")
 return "".join(address+" "+" ".join(entry[1:])+"\n" for entry in groups[0])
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
