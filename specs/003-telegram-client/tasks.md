# Tasks: Replace Telegram Go Client

**Input**: [spec.md](spec.md), [plan.md](plan.md), [research.md](research.md)

## Phase 1 — Characterization

- [x] T001 [US1] Inventory imports, types, methods and custom HTTP interactions from `github.com/go-telegram-bot-api/telegram-bot-api/v5` across `internal/bot/`; map each usage to FR-001 and the internal HTTP client/DTO approach.
- [x] T002 [P] [US1] Add fake API characterization coverage for current polling, command/callback dispatch, send payloads, errors/retries, cancellation and token redaction in `internal/bot/` tests (SC-001).
- [x] T003 [US1] Compare `github.com/go-telegram/bot` with retaining the current raw HTTP client; record why this feature removes the stale SDK instead of adding another one in `research.md` (FR-002, FR-005).

## Phase 2 — Adapter and migration

- [x] T004 [US1] Define narrow internal User/Chat/Message/MessageEntity/CallbackQuery/Update and typed API error DTOs in `internal/bot/`, including safe shared update decoding (FR-001–FR-003).
- [x] T005 [US1] Replace `NewMessage`/`BotAPI.Send` paths with typed `telegramJSON` send requests and context-aware responses; preserve all reply markup, Markdown and WebApp destinations (FR-002–FR-004).
- [x] T006 [US1] Migrate handlers, alerts, reliability and test fakes to internal DTOs; remove the `BotAPI` concrete-type assertion and preserve failure/ack semantics in `internal/bot/` (SC-002).
- [x] T007 [US1] Add polling and HTTP safety fixtures for both shared fields, callbacks, unrelated/malformed updates, offsets, sequential dispatch, cancellation, body limits and sanitized errors in `internal/bot/` tests (SC-001).
- [x] T008 [US1] Remove the old dependency and update `go.mod`/`go.sum`; confirm no imports remain and no replacement SDK was added (FR-005, SC-003).
- [x] T009 [US1] Run bot/package and project verification, review the final diff, and update applicable development documentation (SC-001–SC-003). `make test`, `go vet ./...`, golangci-lint v2.16 and `make build-bot` pass; `docs/development.md` describes the internal DTO/HTTP boundary. No production deployment.

## Dependencies

- T001–T003 establish scope and go/no-go; T004–T006 depend on the accepted candidate.
- T007 follows successful migration and compatibility coverage; T008 is final acceptance.
- This change is separate from the relay transport and VPN dataplane work in `specs/001-relay-perf-hardening/`.
