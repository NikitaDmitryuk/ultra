# Tasks: Same-exit Gaming toggle

**Input**: Design documents in `specs/005-gaming-same-exit-toggle/`

**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/gaming-toggle.md`, `quickstart.md`

## Phase 1: Foundation

- [ ] T001 Add independent Gaming desired/applied generation and safe status fields to the location lifecycle model; preserve ordinary `applied` semantics.
- [ ] T002 Update route repository and SQLC source/generated queries so ordinary and Gaming route credentials are independently visible and transactionally fenced by the requested generation.
- [ ] T003 Add durable, idempotent per-location Gaming operation state and safe status mapping; prevent concurrent stale-generation completion.
- [ ] T004 Define and document exact admin API request, accepted response, status response, and failure codes from `contracts/gaming-toggle.md`.

## Phase 2: User Story 1 - Enable Gaming on Amsterdam (P1)

- [ ] T005 [US1] Add an existing-exit configuration operation that applies Gaming Hysteria2 to the selected main exit without invoking Vultr create/replace or changing server identity.
- [ ] T006 [US1] Verify exit-side Hysteria2 and bridge-only UDP access before creating Gaming credentials; keep Amsterdam Gaming unpublished on any failure.
- [ ] T007 [US1] Create fresh per-subscriber Gaming credentials, apply them to the bridge, and mark the Gaming generation applied only after runtime acknowledgement.
- [ ] T008 [US1] Add Amsterdam location capability action and pending/enabled/error status to the administrator Mini App.
- [ ] T009 [US1] Verify ordinary Amsterdam and Gaming profiles use the same exit ID and are returned in the existing subscription after confirmation.

## Phase 3: User Story 2 - Disable and revoke Gaming (P1)

- [ ] T010 [US2] Implement disable ordering: stop new Gaming publication, remove Gaming credentials from the bridge and wait for acknowledgement, then remove Amsterdam exit listener/firewall capability.
- [ ] T011 [US2] Add global subscription-cache generation fencing so old cached subscription bodies and in-flight refreshes cannot restore a revoked profile.
- [ ] T012 [US2] Ensure re-enable creates new Gaming credentials and old downloaded credentials remain invalid.
- [ ] T013 [US2] Verify the ordinary Amsterdam profile remains independently available and Warsaw Gaming is unchanged through enable/disable transitions.

## Phase 4: User Story 3 - Operation state and recovery (P2)

- [ ] T014 [US3] Show enabling, enabled, disabling, disabled, cleanup-pending, and failed states in the Mini App using confirmed operation state.
- [ ] T015 [US3] Make retries idempotent for the same location and VPS; fence delayed callbacks from earlier generations.
- [ ] T016 [US3] Add failure-injection coverage for exit apply, bridge apply/ack, subscription cache races, cleanup, and retry.

## Phase 5: Release gate

- [ ] T017 Complete `quickstart.md` same-exit validation with a fixed test target and confirm previously issued Gaming credentials are rejected after disable.
- [ ] T018 Resolve and fix the separately tracked near-10x throughput regression and sustained bridge CPU saturation before the next production deployment; record CPU, throughput, RTT, jitter, and route identity before/after.
- [ ] T019 Review production rollout and rollback steps for the main Amsterdam exit; do not create or replace a VPS as part of this feature.

## Dependencies

- T001–T004 are foundational and precede both enable and disable operations.
- T005–T009 deliver the enable path.
- T010–T013 deliver safe revocation and depend on the generation model from Phase 1.
- T014–T016 complete recoverable UI behavior.
- T018 is a hard pre-deployment gate, independent of feature implementation.
- T017 and T019 are required before rollout approval.
