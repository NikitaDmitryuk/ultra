# Research: Consistent VPN Activity in Mini App

## R1. Reuse the existing member UUID and activity endpoint

- **Decision**: The member detail requests the activity summary for the UUID already attached to the member. Reuse the existing admin-only leak endpoint used by the configuration detail.
- **Rationale**: `db.Member` includes UUID. The member page currently fetches monthly member traffic but no IP activity. The config page fetches one-minute and 24-hour distinct-IP counts, thresholds, signals, and suspicious status. No schema or member-to-UUID lookup is required for the current model.
- **Alternatives considered**: Add a new member activity API; rejected because it would duplicate identity resolution and query semantics. Add a new table; rejected because activity is already keyed to the VPN UUID.
- **Evidence**: `internal/bot/members.go` member response; `internal/bot/embed/miniapp/cabinet.js` member detail; `internal/bot/miniapp_api.go` `handleUserLeak`; `internal/bot/embed/miniapp/configs.js` `loadConfigSignals`.

## R2. Keep activity aggregate-only

- **Decision**: Show the existing aggregate counters and signals; do not add raw client IP addresses.
- **Rationale**: The existing admin UI shows distinct-IP counts for one minute and 24 hours, not addresses. The user's reported difference is consistent with the member path lacking the card. Aligning the paths addresses the observed difference without expanding sensitive data exposure.
- **Alternatives considered**: Add an address list or a time-series chart. Neither is required to make the current paths consistent; the existing connections endpoint is not used by the UI and is deferred.

## R3. Keep owner traffic and access activity distinct

- **Decision**: Retain the current owner/monthly traffic view and add a clearly labelled VPN-access activity card.
- **Rationale**: Member traffic is aggregated under Telegram member identity, while the activity summary is scoped to the UUID-backed VPN access. Combining them under one generic “IP” value would hide the identity scope.
- **Alternatives considered**: Replace owner traffic with access metrics; rejected because the measures answer different questions and the existing owner traffic remains useful.

## R4. Use a single shared presentation contract

- **Decision**: Reuse the same rendering and error-state wording on both paths where practical.
- **Rationale**: A shared renderer avoids future divergence in time-window labels, thresholds, or suspicious-status messaging. The current endpoint returns HTTP 503 when telemetry is unavailable, so the UI must not coerce failures to zero.
- **Alternatives considered**: Maintain separate markup in both screens; rejected because the requested outcome is consistent display.
