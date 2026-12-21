# Implementation Plan: Same-exit Gaming toggle

**Branch**: `005-gaming-same-exit-toggle` | **Date**: 2026-12-21 | **Spec**: [spec.md](./spec.md)

## Summary

Add an administrator-controlled, per-location Gaming lifecycle for the already installed Amsterdam exit. Reuse the existing Hysteria2 bridge and exit support, but add an explicit operation for changing an installed exit, separate Gaming desired/applied state from ordinary route readiness, wait for exit and bridge acknowledgement, then invalidate subscription-cache generations. Disabling revokes old Gaming credentials before removing exit-side listeners. No VPS creation or replacement is involved.

## Technical Context

**Language/Version**: Go 1.27.5 (`go.mod`); embedded Mini App JavaScript

**Primary Dependencies**: Existing Xray/XHTTP/Hysteria2, pgx/SQLC, Ansible runtime, Telegram Mini App; no new dependency

**Storage**: PostgreSQL route/capability state and durable operation state; existing bot subscription cache

**Testing**: Existing Go, DB integration, Ansible, and Mini App suites; future feature-specific checks in [quickstart.md](./quickstart.md)

**Target Platform**: Linux bridge and exit VPS; Telegram Mini App

**Project Type**: Go relay, Admin API, bot, and embedded web UI

**Performance Goals**: Do not add a per-packet database call, extra traffic hop, or recurring data-plane worker. Both protocol profiles must use the same exit for a valid comparison.

**Constraints**: Existing Gaming is enabled only during Vultr create/replace. Main-exit reconfiguration must be durable and idempotent. Runtime changes can briefly reconnect existing clients, which the administrator accepts. The bridge currently shows a separate 10x throughput regression and sustained 97–98% CPU snapshots; that issue is a hard pre-deployment blocker and is investigated separately.

**Scale/Scope**: One main Amsterdam exit, one existing bridge, current subscriber set, and existing Gaming-capable exits such as Warsaw. No new VPS or additional subscription.

## Constitution Check

- **Hot path**: Pass with a constraint. Toggle orchestration is control-plane only; both protocols use the same bridge and exit. Do not add database work to packet forwarding.
- **Performance evidence**: Blocked for production release until the independently reported bridge CPU/throughput regression is diagnosed and fixed. Gaming A/B results must hold the exit and test target constant.
- **Node budget**: No new daemon or dependency. Exit listener/firewall additions reuse the existing relay and Ansible tasks. Measure resource effect before enabling in production.
- **Storage**: Use PostgreSQL migrations and existing pgx/SQLC ownership; no second ORM or store.
- **Operational safety**: Admin-only action, strict SSH pins, staged apply, idempotent retries, explicit failures, and runtime acknowledgement. No deploy is part of this plan.

## Phase 0 Research Summary

See [research.md](./research.md). Existing Vultr offers support Gaming only during create/replace; the main exit has reusable Ansible/Xray Hysteria2 configuration but no current Mini App lifecycle operation. `vpn_locations.applied` currently gates ordinary and Gaming route credentials together, and bot-side subscription cache has no location-wide invalidation. The design therefore needs independent Gaming apply state and a durable, acknowledged toggle workflow.

## Phase 1 Design Summary

- [Data model](./data-model.md) defines per-location desired/applied generation, operation phases, and route credentials.
- [Admin API contract](./contracts/gaming-toggle.md) defines the administrator action, status polling, and acknowledgement boundary.
- [Quickstart](./quickstart.md) defines same-exit validation, revocation, cache, failure, and unaffected-route checks.

## Project Structure

```text
internal/cloud/                 existing managed-exit capability patterns
internal/adminapi/              protected capability and operation API
internal/db/                    route state, migration, and repositories
internal/proxy/                 Xray route and Gaming health probes
cmd/ultra-relay/                runtime apply and acknowledgement
internal/bot/                   Mini App API and subscription cache
internal/bot/embed/miniapp/     Gaming toggle UI
deploy/ansible/                 existing exit Gaming Hysteria2 tasks
specs/005-gaming-same-exit-toggle/
```

**Structure Decision**: Extend existing control-plane and relay modules; keep the traffic path unchanged. Implement a durable per-location operation rather than overloading the Vultr create/replace operation, which would risk billing for another VPS.

## Complexity Tracking

| Violation | Why Needed | Simpler Alternative Rejected Because |
|-----------|------------|--------------------------------------|
| Durable toggle state and separate Gaming acknowledgement | Exit configuration, bridge route credentials, and subscription cache apply at different times | Reusing `vpn_locations.applied` temporarily hides the ordinary Amsterdam profile; a single synchronous button cannot safely report remote failures or revoke old credentials |
