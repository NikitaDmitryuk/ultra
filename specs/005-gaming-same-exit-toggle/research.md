# Research: Same-exit Gaming toggle

## Decision 1: Configure the existing exit; do not create or replace a VPS

**Decision**: The Mini App action targets the existing Amsterdam exit and its location record. It uses the installed-exit configuration path, not a Vultr quote/create/replace operation.

**Rationale**: The current cloud offer workflow can request Gaming during create or replacement (`internal/cloud/service.go`, `internal/cloudinstall/provisioner.go`). The exit spec already has `gaming_enabled`, and Ansible already configures the Gaming landing, Hysteria2 exit inbound, and UDP firewall rules (`internal/config/spec.go`, `deploy/ansible/roles/relay/tasks/main.yml`). There is no existing operation that reconciles Gaming capability on an already installed primary exit.

**Alternatives considered**:

- Creating a duplicate Amsterdam VPS: rejected because it adds cost and tests a different physical server.
- Enabling Gaming only on the current Germany operation: rejected because it does not hold egress location constant against the Amsterdam ordinary profile.

## Decision 2: Model a location-level desired state and independent applied state

**Decision**: Track Gaming enablement independently from ordinary route readiness. Use a generation or equivalent durable operation state to distinguish requested, applied, and failed transitions.

**Rationale**: `RouteRepo.PublishWithGaming` updates `vpn_locations.gaming_enabled`, creates/deletes per-user Gaming credentials, and resets the shared `applied` flag when Gaming changes (`internal/db/repo_routes.go`). `AttachRouteCredentials` gates both ordinary and Gaming route credentials on that shared flag (`internal/db/queries/routes.sql`). Reusing it for an Amsterdam-only toggle can remove the ordinary route while Gaming applies. A separate Gaming acknowledgement preserves the ordinary profile.

**Alternatives considered**:

- Reusing `vpn_locations.applied`: rejected because it couples ordinary profile publication to Gaming operations.
- Hiding the profile only in the Mini App/subscription: rejected because previously downloaded credentials would still authenticate.

## Decision 3: Apply enable and disable in different safe orders

**Enable order**:

1. Persist the desired generation and pending state.
2. Configure Amsterdam exit Gaming inbound and bridge-only UDP firewall access.
3. Verify the Hysteria2 path and exit readiness.
4. Create fresh per-subscriber Gaming credentials and apply the bridge runtime.
5. After bridge acknowledgement, mark Gaming applied and advance subscription cache generation.

**Disable order**:

1. Persist disable intent and stop returning Gaming in newly rendered subscriptions.
2. Remove Gaming credentials from the bridge runtime and wait for acknowledgement; this revokes already imported profiles on reconnect.
3. Invalidate cached subscription bodies.
4. Remove the Amsterdam exit Hysteria2 inbound and associated firewall rule.
5. Mark the operation disabled after exit-side cleanup succeeds.

**Rationale**: Publishing before both runtime and exit are ready exposes a broken profile. Removing exit support before bridge revocation leaves stale credentials advertised. Re-enable must create fresh UUIDs so old downloaded credentials cannot become valid again.

**Accepted effect**: Xray user-set changes may briefly reconnect clients. The administrator explicitly accepts a short reconnect. Ordinary Amsterdam routing must remain logically enabled and must not disappear from subscriptions during the Gaming transition.

## Decision 4: Fence cached subscriptions with a shared revision

**Decision**: Add a location/capability generation to subscription cache validity, or an equivalent durable invalidation mechanism that covers every subscriber and in-flight cache refreshes.

**Rationale**: Bot subscription cache can serve a last-confirmed response while upstream is unavailable (`internal/bot/subscription_cache.go`). Existing invalidation is token-oriented; a global location toggle affects many tokens. Cache expiry alone would not meet immediate profile removal requirements.

**Alternatives considered**:

- Wait for regular TTL: rejected because the user explicitly expects disable to remove the profile and stale cache could keep returning it.
- Clear cache rows without a generation fence: rejected because an in-flight refresh can repopulate stale content.

## Decision 5: Keep both profiles pinned to the same exit for comparison

**Decision**: The Amsterdam Gaming profile is fixed to the existing main exit and blocks if that exit is not eligible. The ordinary Amsterdam route keeps the project's normal failover behavior. An A/B run is valid only when runtime status confirms both effective exit IDs are Amsterdam.

**Rationale**: Gaming routes already fail closed rather than falling back to an ordinary-only exit (`internal/auth/exit_selection.go`). A same-country label is not sufficient; the same exit identity is needed to compare protocol paths.

**Measurement note**: Use the same user/device and manually fixed Speedtest server or another fixed target. Ookla may pick a nearby test server based on location and ping, so its selected server country is not an exit-country proof. Sources: [Ookla server selection](https://s1.ooklaserver.org/help/guides/how-does-speedtest-select-a-server) and [changing the Speedtest server](https://s1.ooklaserver.org/help/guides/what-does-changing-the-speedtest-server-do).

## Blocking production gate

Do not enable this feature in production or perform the next deployment until the separately reported near-10x throughput regression and sustained bridge CPU saturation are diagnosed and fixed. That investigation is not evidence that Gaming caused the regression and is not included in this feature's implementation scope.
