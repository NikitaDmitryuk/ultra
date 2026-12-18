package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

type manualUpdateSchemaAudit struct {
	Role           string   `json:"role"`
	SchemaVersion  int      `json:"schema_version"`
	TunnelCategory string   `json:"tunnel_category"`
	RetiredFields  []string `json:"retired_fields"`
	IdentityFields []string `json:"identity_fields"`
}

const manualUpdateSchemaAuditProgram = `import json,sys
s=json.load(open(sys.argv[1]))
retired=[]
for k in ('reality','mimic_preset','legacy_public_enabled','vless_flow','xray_wire','tunnel_transport','tunnel_xmux'):
 if k in s:retired.append(k)
for obj in ('primary_xhttp','public_xhttp_tls','splithttp_tls'):
 v=s.get(obj)
 if isinstance(v,dict):
  for k in ('mode','alpn','fingerprint','xmux','download','sni_mode','omit_sni'):
   if k in v:retired.append(obj+'.'+k)
v=s.get('anti_censor')
if isinstance(v,dict):
 for k in ('public_xhttp_port','reality_fingerprints','grpc_initial_window_size','profile','fragment','splithttp_padding','splithttp_max_chunk_kb'):
  if k in v:retired.append('anti_censor.'+k)
for i,v in enumerate(s.get('public_entries',[])):
 if isinstance(v,dict) and 'xhttp_reality_port' in v:retired.append('public_entries[].xhttp_reality_port')
for obj in ('subscription_bridges','subscription_preview_bridges'):
 for v in s.get(obj,[]):
  if isinstance(v,dict):
   for k in ('public_key','short_id'):
    if k in v:retired.append(obj+'[].'+k)
t=s.get('tunnel_transport')
if t is None or t in ('splithttp','xhttp'):transport='xhttp'
elif t=='grpc':transport='grpc'
else:transport='unknown'
identity=[]
for k in ('listen_address','public_host','vless_port','splithttp_host','splithttp_path'):
 if k in s and s[k] not in ('',None):identity.append(k)
v=s.get('splithttp_tls')
if isinstance(v,dict) and v.get('server_name'):identity.append('splithttp_tls.server_name')
v=s.get('exit')
if isinstance(v,dict):
 for k in ('address','port','tunnel_uuid','pinned_peer_cert_sha256'):
  if v.get(k):identity.append('exit.'+k)
v=s.get('exit_cert')
if isinstance(v,dict):
 for k in ('cert_file','key_file'):
  if v.get(k):identity.append('exit_cert.'+k)
for obj in ('primary_xhttp','public_xhttp_tls'):
 v=s.get(obj)
 if isinstance(v,dict):
  for k in ('host','path','server_name','port','backend_port','published','certificate_file','key_file'):
   if v.get(k):identity.append(obj+'.'+k)
print(json.dumps({'role':s.get('role',''),'schema_version':s.get('schema_version',0),'tunnel_category':transport,'retired_fields':sorted(set(retired)),'identity_fields':sorted(set(identity))},separators=(',',':')))
`

var manualUpdateSafeFieldName = regexp.MustCompile(`^[a-z_]+(\[\])?(\.[a-z_]+(\[\])?)*$`)

func readManualUpdateSchemaAudit(
	ctx context.Context,
	plan *installplan.InstallPlan,
	hosts []manualUpdateHost,
) ([]manualUpdateSchemaAudit, error) {
	results := make([]manualUpdateSchemaAudit, 0, len(hosts))
	for i, host := range hosts {
		raw, err := host.call(ctx, plan,
			[]string{"python3", "-c", manualUpdateSchemaAuditProgram, "/etc/ultra-relay/spec.json"}, nil, false)
		if err != nil {
			return nil, fmt.Errorf("active schema audit failed for %s %d", host.role, i+1)
		}
		var result manualUpdateSchemaAudit
		if json.Unmarshal(raw, &result) != nil || result.Role != expectedSchemaAuditRole(host.role) ||
			result.SchemaVersion < 1 || (result.TunnelCategory != "xhttp" && result.TunnelCategory != "grpc" && result.TunnelCategory != "unknown") ||
			!safeSchemaAuditFields(result.RetiredFields) || !safeSchemaAuditFields(result.IdentityFields) {
			return nil, errors.New("active schema audit returned invalid sanitized data")
		}
		results = append(results, result)
	}
	return results, nil
}

func expectedSchemaAuditRole(role string) string {
	if role == "bridge" {
		return "bridge"
	}
	return "exit"
}

func safeSchemaAuditFields(fields []string) bool {
	if !sort.StringsAreSorted(fields) {
		return false
	}
	for _, field := range fields {
		if !manualUpdateSafeFieldName.MatchString(field) {
			return false
		}
	}
	return true
}
