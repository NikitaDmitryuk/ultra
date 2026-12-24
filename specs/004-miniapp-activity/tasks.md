# Tasks: Consistent VPN Activity in Mini App

**Input**: Design documents from `specs/004-miniapp-activity/`

**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/activity-summary.md`, `quickstart.md`

**Organization**: Tasks are grouped by independently testable user story.

## Phase 1 — Setup

- [x] T001 Confirm the member UUID and leak-summary response shape before changing UI behavior; keep the API and DB schema unchanged. Existing UI tests had no endpoint coverage, so focused handler coverage was added separately.

## Phase 2 — User Story 1: Same IP activity from either path (Priority: P1)

**Goal**: Show the same aggregate activity for the same VPN UUID from member and configuration details.

**Independent Test**: With deterministic activity data for a member UUID, open the member and access details in preview and compare both counts, thresholds, status, and signals; exercise success, zero, and unavailable states.

- [x] T002 [P] [US1] Add focused success, admin-authentication, missing-UUID, and telemetry-unavailable contract tests for `GET /api/users/{uuid}/leak` in `internal/bot/miniapp_api_leak_test.go`.
- [x] T003 [US1] Extract or expose a shared aggregate activity-card renderer and consistent labels in `internal/bot/embed/miniapp/configs.js` for use by both configuration and member details.
- [x] T004 [US1] Add the activity card to member detail, request it using the member's UUID, guard against stale async responses, and retain the separate monthly owner-traffic section in `internal/bot/embed/miniapp/cabinet.js`.
- [x] T005 [US1] Extend deterministic activity success/zero/unavailable fixtures for member-detail preview in `internal/bot/embed/miniapp/preview/demo.js`.
- [x] T006 [US1] Verify empty UUID, request failure, successful zero, and retry behavior without conflating error with zero in the cabinet DOM regression test and deterministic preview fixtures.

## Phase 3 — User Story 2: Understand identity and period (Priority: P2)

**Goal**: Clearly distinguish Telegram owner traffic from VPN-access activity and label every metric window.

**Independent Test**: Open the same access through both paths at a narrow viewport and confirm the owner/access identity and the one-minute/24-hour labels remain clear.

- [x] T007 [P] [US2] Add or align labels and responsive layout for the access activity card in `internal/bot/embed/miniapp/cabinet.css` without changing the existing mobile navigation. Verified member and configuration details at 390×844; owner traffic is distinct and activity metrics retain matching labels.
- [x] T008 [US2] Ensure the member and configuration detail use identical time-window labels, thresholds, and suspicious-status text through the shared renderer in `internal/bot/embed/miniapp/configs.js`.

## Final Phase — Acceptance

- [x] T009 Run the local preview scenarios from `specs/004-miniapp-activity/quickstart.md` against both `/preview/admin.html` member detail and configuration detail; update `docs/development.md` only if the preview instructions or embedded-resource behavior changed. 2026-12-18: `make test-ui` passed (Node UI tests 3/3); manual review at 390×844 confirmed matching activity labels/status in member and configuration details, with owner traffic separate. Embedded-resource behavior was unchanged.

## Dependencies & Execution Order

- T001 establishes the unchanged API contract.
- T002 can be implemented before the UI changes. T003 precedes T004 and T008. T005 supplies deterministic states for T004/T006.
- T007 can proceed in parallel with T002/T005 because it owns a separate CSS file; final acceptance T009 depends on all story tasks.
- No schema or API migration is required. The MVP is US1; US2 makes the identity scope and periods clear before production acceptance.
