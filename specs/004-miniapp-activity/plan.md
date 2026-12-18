# Implementation Plan: Consistent VPN Activity in Mini App

**Branch**: `004-miniapp-activity` | **Date**: 2026-12-18 | **Spec**: [spec.md](./spec.md)

## Summary

Add the existing aggregate IP-activity card to the administrator's Telegram-member detail and make it match the VPN-access detail for the same UUID. Reuse the current member UUID and leak-summary contract. Keep owner traffic totals separate from access-level activity. No database migration, new service, external dependency, or raw-IP display is needed.

## Technical Context

**Language/Version**: Go 1.27.5 for the application; embedded HTML/CSS/JavaScript for Mini App views.

**Primary Dependencies**: Existing Mini App API, `internal/bot` embedded assets, existing PostgreSQL telemetry repository; no new dependencies.

**Storage**: Existing PostgreSQL telemetry tables; schema unchanged.

**Testing**: Existing bot handler tests and local Mini App preview at `scripts/preview-bot.py`; add characterization/handler coverage for the existing leak contract and verify both rendered paths with deterministic demo data.

**Target Platform**: Telegram Mini App in mobile and desktop webviews; local loopback preview for development.

**Project Type**: Go service with embedded browser UI.

**Performance Goals**: One additional aggregate-activity request when an administrator opens a member detail. No request on member-list rendering. No change to VPN packet/data plane.

**Constraints**: Admin-only activity endpoint; use explicit 1-minute and 24-hour windows; preserve current thresholds and signals; unavailable data must not render as zero; no raw client IPs or new API/data model.

**Scale/Scope**: Two administrator detail paths, one UUID-backed VPN access, and its existing activity summary.

## Constitution Check

| Principle | Gate |
|---|---|
| I. Hot path performance | Pass: change is limited to admin UI/API calls and does not run in client traffic handling. Avoid requests from list rows. |
| II. Censorship resistance | Pass: public ingress, Xray profile, and client transport remain unchanged. |
| III. Small autonomous nodes | Pass: reuse one existing summary endpoint; no recurring task or new server process. |
| IV. One storage schema | Pass: no new table, ORM, or persistence layer. |
| V. Required checks | Before release, run bot handler tests and inspect local admin/member preview in both loading and failure states. |
| VI. Operational safety | Pass: use synthetic preview identities; no production access or infrastructure values in tracked files. |

## Phase 0 — Research

Completed from current source inspection; decisions are in [research.md](./research.md).

## Phase 1 — Design

The member object already carries the UUID. The member view can call the same admin-only leak-summary endpoint as the configuration detail. Share presentation logic where practical so labels, thresholds, and error states cannot drift. See [data-model.md](./data-model.md) and [contracts/activity-summary.md](./contracts/activity-summary.md).

## Project Structure

### Documentation (this feature)

```text
specs/004-miniapp-activity/
├── spec.md
├── plan.md
├── research.md
├── data-model.md
├── contracts/activity-summary.md
├── quickstart.md
├── checklists/requirements.md
└── tasks.md
```

### Source Code

```text
internal/bot/
├── miniapp_api.go                         # Existing admin-only leak summary endpoint
├── miniapp_api_test.go                    # Existing endpoint contract coverage, extend if needed
└── embed/miniapp/
    ├── cabinet.js                         # Member detail and activity-card loading
    ├── configs.js                         # Shared activity-card rendering or access view
    ├── dashboard.js                       # Config detail composition if shared rendering moves
    └── preview/demo.js                     # Deterministic preview response

scripts/preview-bot.py                     # Local preview server; no production data
```

**Structure Decision**: Keep the behavior in the existing embedded Mini App and existing API. No new package, endpoint, or data table is warranted because the member object already provides the VPN UUID and the access screen already obtains the exact summary needed.

## Design Review

- `GET /api/users/{uuid}/leak` remains the single source of aggregate activity for both views.
- The member screen continues to show owner-level monthly traffic separately and labels the activity card as belonging to the VPN access.
- Only aggregate counts and existing signals are shown; raw source IPs are not added.
- Stale asynchronous responses must not overwrite a newly opened member/access detail; preserve the current `viewVersion` guard.
- No production environment is used for preview or acceptance.
