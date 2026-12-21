# Tasks: Relay Diagnostics Profiler

**Input**: Design documents from `specs/006-relay-diagnostics-profiler/`

**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/diagnostics.md`, `quickstart.md`

## Phase 1: Capture engine

- [x] T001 [US1] Implement the single-capture manager, state transitions, cancellation, expiry, and private size-capped artifact storage in `internal/diagnostics/manager.go`.
- [x] T002 [P] [US1] Implement bounded CPU and Go execution trace writers in `internal/diagnostics/profile.go`.
- [x] T003 [P] [US2] Implement block and mutex capture with sampling-setting cleanup in all exit paths in `internal/diagnostics/synchronization.go`.
- [x] T004 [US2] Implement validated Linux interface enumeration and bounded RX/TX sampling in `internal/diagnostics/network_linux.go`.

## Phase 2: Authenticated API

- [x] T005 [US1] Add safe capabilities, start, status, cancel, download routes matching `contracts/diagnostics.md` in `internal/adminapi/diagnostics.go`.
- [x] T006 [US3] Wire the diagnostics manager and private temporary directory lifecycle in `cmd/ultra-relay/runtime.go` setup and shutdown.
- [x] T007 [US1] Add API tests for authentication, one-active-capture fencing, cancellation, size limits, expiry, and attachment handling in `internal/adminapi/diagnostics_test.go`.

## Phase 3: Operator Mini App

- [x] T008 [US3] Add diagnostics capture controls and clear aggregate-network/profile-impact labels to `internal/bot/embed/miniapp/dashboard.js`.
- [x] T009 [US3] Add responsive styling and accessible running/completed/error states in `internal/bot/embed/miniapp/cabinet.css`.
- [x] T010 [US3] Add Mini App tests for supported modes, active capture conflict, cancel, download, and expired state in `scripts/test-cabinet.cjs`.

## Phase 4: Verification and documentation

- [ ] T011 [US2] Verify CPU and trace artifacts with Go tooling and synchronization-setting restoration with failure injection in `internal/diagnostics/profile_test.go`.
- [ ] T012 [US2] Verify network samples against generated local interface traffic and counter reset behavior in `internal/diagnostics/network_linux_test.go`.
- [x] T013 [P] [US3] Document the authenticated operator workflow, artifact retention, and capture overhead in `docs/development.md`.
- [ ] T014 [US1] Run the `quickstart.md` scenarios and repository checks, then record results in `specs/006-relay-diagnostics-profiler/tasks.md`.

## Dependencies

- T001 blocks T002–T004 and API integration.
- T005–T007 depend on the capture manager and are prerequisites for the Mini App.
- T008–T010 depend on the API contract.
- T011–T014 complete the release gate; profiling artifacts and no-public-listener behavior must be verified locally before deployment.
