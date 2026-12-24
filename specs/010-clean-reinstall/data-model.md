# Data model

No new DB tables, migrations or persisted distributed protocol. These entities are conceptual, with small private operator records only. Sensitive source files remain in existing secure locations or explicitly approved private storage; no secret values in diagnostics. Status record is a hint, not authorization.

## Candidate

- `Candidate.release`: immutable verified manifest/commit and artifact digest set, from isolated committed build.
- `Candidate.inputs`: frozen private config (0600) and references/digests to verified inputs; no secret content in reports, never replace canonical config during prepare.
- `Candidate.schema`: exact supported migration version set and read-only structural/permission expectations.

## Scope

- `Scope.targets`: unique host identities and roles, including current bridge/static, managed, former, primary and operator/external sources; only confirmed current non-DB roles eligible for cleanup.
- `Scope.exclusivity`: explicit operator acceptance for exact scope/window and evidence of stopping/isolating independent mutation sources; invalidate on uncertainty, no promise against independent root.
- `Scope.transport`: physical interface/source and pinned host identities; explicitly accepted per-host TOFU for only missing pin, no implicit fallback or mismatch acceptance.
- `Scope.protected`: concrete preserved objects/identities including primary system identifier, database, migration set, tunnel/replica, cert/keys, route identities and necessary evidence. Unknown overlap blocks.

## Observation

- `Observation.kind`: `old`, `isolated`, `candidate-staged`, `candidate-active`, `absent`, `unknown`; per exact object/host, derived from actual live state not receipt; unknown never authorizes mutation.
- `Observation.writers`: current activation paths, units/jobs, process/cgroup and external operation findings; fresh before every destructive phase, not a claim of future root behavior.
- `Observation.ownedObjects`: exact role-specific unit/leaf or verified isolated tree; file identity, ancestry/alias/mount and preservation checks; no unknown or broad prefix ownership.

## ManagedBinding

- `ManagedBinding.route`: immutable authoritative DB route UUID/address/port/tunnel ID and expected TLS identity during clean reinstall; not a destructive target.
- `ManagedBinding.operation`: linked DB operation and external resource/action identity plus relevant private local evidence, no guessed mapping or deletion.
- `ManagedBinding.outcome`: reconciled terminal fact or unresolved; unresolved prevents cleanup of evidence, activation of mutating workers and overall success; no automatic repeat of provider effect.

## Run

- `Run.scopeCandidate`: immutable binding to one Scope and Candidate; changing either requires inspection/reapproval, previous partial outcomes remain visible.
- `Run.status`: `prepared`, `inspected`, `maintenance`, `isolated`, `vpn-installed`, `vpn-verified`, `publication-verified`, `complete`, `blocked`; stages are hints, re-observe on resume. `complete` requires all requested validations (publication optional only by explicit desired config) and safe automation activation.
- `Run.evidence`: private 0600 record of last observed step, reason/blocker and outcomes including per-route VPN/ping, schema/preserved identity and config correspondence; sanitized outward status. Atomic durable record under local serialization, never proof of remote side effect.

Relations: scope contains protected objects, allowed targets and observed external sources; candidate and scope bind one run; observations describe exact objects; managed binding associates a protected route and operation. Evidence is retained until no unresolved effects need it. Lost/contradictory record means rebuild verified observations or stop, not restart blindly. No reliance on legacy record format.
