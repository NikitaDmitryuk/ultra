# Admin Gaming toggle contract

This is a design contract for an administrator-only Mini App action and its protected relay control operation. Exact route names may follow existing API conventions during implementation.

## Request

```json
{
  "enabled": true,
  "expected_generation": 4
}
```

- Target is an existing location/exit ID; the request cannot include a new provider region, VM plan, price, or replacement ID.
- Only an authenticated Mini App administrator may request a change.
- `expected_generation` provides stale-write protection. Repeating the same desired state is idempotent.
- The server verifies that the target exit supports the installed Gaming configuration path before accepting an enable request.

## Accepted response

```json
{
  "location_id": "<opaque-id>",
  "generation": 5,
  "desired_enabled": true,
  "state": "enabling"
}
```

The action response is not a success acknowledgement. The Mini App shows pending and polls the existing operation/status surface until `enabled`, `disabled`, or `failed`.

## Confirmed status

```json
{
  "location_id": "<opaque-id>",
  "generation": 5,
  "desired_enabled": true,
  "state": "enabled",
  "ordinary_route_state": "applied",
  "gaming_route_state": "applied"
}
```

The response must not expose tunnel UUIDs, SSH details, private addresses, tokens, or raw Ansible output. Error messages use safe stable codes.

## Disable contract

For a disable request, new subscription renders stop exposing the Gaming profile as soon as disable intent is committed. The server reports `disabled` only after the bridge has acknowledged removal of the old Gaming credential and exit-side Hysteria2 cleanup is complete. Subscription cache generation is advanced so old cached bodies cannot be served as current.

## Failure and retry

- A failed enable leaves Gaming unavailable and the ordinary route intact.
- A failed disable after bridge revocation keeps the old Gaming credential denied and reports cleanup pending/failed; it must not claim that exit-side cleanup completed.
- Retry applies the same generation and target VPS; it does not quote or create a new VPS.
- A newer toggle request fences all delayed callbacks from earlier generations.
