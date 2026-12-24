# Validation guide (future implementation, not a production runbook)

All commands for local checks only. Planned test entry points do not exist yet. Do not connect to or stop working VPN, change host routes, read production secrets or run installer during planning.

## Prerequisites

- Separate isolated Linux VMs (local virtualization or explicitly allocated lab), real systemd/cgroup v2, network-separated operator, bridge, static exit, managed exit, dedicated primary and a retained standby; SSH host keys and all credentials generated for test. A former controller/exit or another VM acting as external writer. No production routing or credentials, fake DNS/provider service with deterministic delayed/ambiguous effects. No new production VPS.
- Test-only config 0600, separate private workspaces and pinned SSH, explicit lab target allowlist; independently seeded test PostgreSQL from supported sanitized schema/data fixtures. Use a dedicated validated test DSN when running DB integration (db.Open migrates). Do not inherit DATABASE_URL for local tests. A lab-only architecture representative of actual target, client able to force individual routes and verify actual egress identity; Happ client check in an isolated compatible environment or explicitly record not tested and block full acceptance.
- Candidate built from committed test source; development probe builds distinguish from release acceptance. Snapshot preconditions: DB schema/version set and rows, retained identities, protected path sentinels, baseline real VPN and timing.

## Local checks (after implementation)

```sh
env -u DATABASE_URL go test ./cmd/ultra-install ./cmd/ultra-relay ./internal/db ./internal/cloud ./internal/deployansible
python3 scripts/test-clean-reinstall.py
make test-ansible
make harness-check
```

Then run dedicated DB integration via project test runner with explicitly isolated test DSN, plus `make test`, `make vet`, `make lint` per development matrix (no accidental DATABASE_URL). Ansible lint and syntax checks of affected playbooks; Xray ValidateJSON for generated config. No claim of DB integration from skipped tests.

## Lab scenarios (runner planned: scripts/test-clean-reinstall-lab.py)

Each scenario starts from independent fixture/snapshot, except deliberate resume. Record sanitized results, including actual service state, route identity, application rows and schema snapshots, provider call counts, per-exit data/ping, measured downtime and restoration stage. Do not use the existing production `make deploy` to run this guide.

1. US1: old VPN carrying traffic, old/unknown receipt and pending operations. Run prepare/inspect using lab inputs: active traffic and server state unchanged; wrong host key/route via virtual VPN/incompatible schema fails before stop. Test input changes and explicit TOFU policy with generated keys.
2. US2: completed provider bindings; read-only DB schema match; old workers/services/timers/queued jobs, detached worker and external controller. First demonstrate refusal until all are resolved; then apply with witnessed exclusive lab maintenance. Seed unrelated services, symlinks/hardlinks, nested bind mount, preserved identities and PostgreSQL sentinels; each unsafe variant refuses before deletion, safe variant preserves all sentinels. Verify real systemd stop/start barriers including reboot and activation. Repeat with old receipt absent, corrupt or incompatible; require same successful result without interpreting it. Verify all static and managed routes independently, public listener, subscription and bot. No provider create/delete; no DB DDL. Deliberately change schema and verify startup/reconnect fail without mutation.
3. Fault injection: interrupt before/after barrier, namespace isolation, runtime cleanup, file installation, unmask/enable/start, VPN verification and publication; drop SSH response after remote effect; kill operator while remote worker survives, reboot and attempt overlapping script; simulate external action accepted without response, delayed provider create/delete outcome/unknown linkage. On resume, assert no new runtime deleted, no unknown provider call replay, no old dispatch, protected objects intact; blocked paths report concrete next observation. Unknown/exclusive-window loss stops; no test claims arbitrary root absence.
4. US3: initially active VPN with publication off; prove per-route egress, then fail one managed/static probe, verify no publish. Recover path, publish and validate per-exit ping endpoint, subscription headers and client-visible behavior. Inject publication/verification failure, repeat without cleanup; VPN remains usable where healthy, status partial until resolved. Confirm canonical config 0600 matches actual validated state after approved change.
5. Verify retirement/new fleet activation: pending/unknown DB operations or ambiguous external effects block new writers; reconcile fixture externally and check new controller uses only approved namespace/identity. Verify routine user-visible functions using simulated provider, no actual purchase/delete by reinstall. Preserve previous route IDs and subscription keys.

Acceptance requires real systemd/SSH/DB/VPN results, not just simulation. Record per-case outcome, time from first stop to verified VPN and independently to verified publication. No numeric SLA assumed. If lab or client unavailable, report blocker separately from code/unit tests. See [contracts/reinstall.md](contracts/reinstall.md) and [data-model.md](data-model.md) for allowed effects and resume rules.
