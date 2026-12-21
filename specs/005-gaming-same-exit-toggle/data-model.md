# Data model: Same-exit Gaming toggle

## Location capability

Existing `vpn_locations` remains the user-facing location record and keeps its current ordinary route state. Gaming needs independent lifecycle state:

| Attribute | Meaning |
|---|---|
| `gaming_enabled` | Desired administrator setting for this location |
| `gaming_generation` | Monotonic fencing number incremented for each accepted toggle request |
| `gaming_applied_generation` | Latest generation acknowledged by exit and bridge |
| `gaming_state` | `disabled`, `enabling`, `enabled`, `disabling`, or `failed` |
| `gaming_error_code` | Safe, bounded failure code; no SSH stderr, secrets, or raw remote output |

The exact representation can use equivalent columns or a child state row, but ordinary `applied` must remain independent.

## Gaming route credentials

One route credential per eligible subscriber and location, with purpose `gaming`, bound to one `exit_id` and auth UUID. Disable removes the active credential from bridge admission. Re-enable creates a new UUID; old downloaded credentials are never restored.

## Toggle operation

One active durable operation per location/generation:

```text
disabled -> enabling -> enabled
enabled  -> disabling -> disabled
enabling/disabling -> failed -> retry same desired generation or supersede with a newer request
```

Transitions are idempotent and fenced by `gaming_generation`. An acknowledgement for an older generation cannot overwrite a newer administrator request.

## Subscription visibility

- Ordinary route visibility continues to use the ordinary route's existing publication/application state.
- Gaming visibility requires desired enabled state, matching exit readiness, Gaming credential present, and bridge acknowledgement for the current Gaming generation.
- The bot-side subscription cache must include a durable capability revision or equivalent generation in its validity check so a global toggle invalidates cached responses for all subscriber tokens and prevents stale in-flight refreshes from restoring a revoked credential.

## Relationships

```text
vpn_locations 1 -> N vpn_route_credentials
vpn_locations 1 -> N gaming toggle generations (one current, optional retained audit)
gaming route credential N -> 1 exit_nodes row
subscription cache entry -> current capability generation
```

No second subscription entity is introduced. Existing `exit_nodes`, `vpn_locations`, and route credential identity remain authoritative.
