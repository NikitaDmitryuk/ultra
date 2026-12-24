# Feature Specification: Gaming profile on an existing exit

**Feature Branch**: `005-gaming-same-exit-toggle`

**Created**: 2026-12-21

**Status**: Draft

**Input**: User description: Enable a Gaming profile on the existing Amsterdam main exit so ordinary and Gaming profiles use the same country and exit for comparison. Add an administrator button to enable or disable Gaming per location; when disabled, remove it from subscriptions and revoke previously downloaded Gaming profiles.

## User Scenarios & Testing

### User Story 1 - Enable Gaming on Amsterdam (Priority: P1)

As an administrator, I can enable Gaming on the existing Amsterdam exit without ordering another VPS. After the exit and bridge confirm the capability, subscribers receive both the ordinary Amsterdam profile and a Gaming profile in the same subscription. Both profiles use the same Amsterdam egress while it is healthy.

**Why this priority**: This enables a meaningful protocol comparison without changing exit geography or adding server cost.

**Independent Test**: Enable Gaming for Amsterdam in a test deployment; refresh one subscription and verify the ordinary and Gaming profiles are both present and route to the same exit.

**Acceptance Scenarios**:

1. **Given** Amsterdam has ordinary service enabled and Gaming disabled, **When** an administrator enables Gaming, **Then** no VPS is created and Gaming is published only after the exit and bridge confirm the configuration.
2. **Given** Gaming is enabled and applied, **When** a subscriber refreshes the existing subscription, **Then** it contains the ordinary Amsterdam profile and one Gaming profile labelled for the Netherlands.
3. **Given** both profiles are healthy, **When** traffic uses either profile, **Then** both profiles use the same Amsterdam exit and egress identity.

### User Story 2 - Disable and revoke Gaming (Priority: P1)

As an administrator, I can disable Gaming for Amsterdam. The Gaming profile disappears from refreshed subscriptions and a previously downloaded Amsterdam Gaming credential stops authenticating after the bridge confirms revocation. The ordinary Amsterdam profile remains available.

**Why this priority**: The protocol must be switchable off for all subscribers, including credentials already imported into Happ.

**Independent Test**: Disable Gaming; verify the updated subscription has no Amsterdam Gaming profile, an old Gaming credential is rejected after runtime acknowledgement, and the ordinary profile still connects.

**Acceptance Scenarios**:

1. **Given** Amsterdam Gaming is applied, **When** an administrator disables it, **Then** the Mini App reports a pending disable until the bridge has applied credential revocation.
2. **Given** the disable operation is confirmed, **When** subscribers refresh and when an old Gaming credential reconnects, **Then** no Gaming profile is returned and the old credential is rejected.
3. **Given** Amsterdam Gaming is disabled, **When** the Amsterdam ordinary profile is used, **Then** ordinary service remains available; Warsaw Gaming is unchanged.

### User Story 3 - See toggle operation state (Priority: P2)

As an administrator, I can see whether the Gaming toggle is enabling, enabled, disabling, disabled, or failed, and retry a failed operation without creating another VPS.

**Why this priority**: Remote configuration and runtime application are asynchronous; the UI must not claim that a profile is available or revoked before acknowledgement.

**Independent Test**: Simulate an exit configuration failure and a bridge apply delay; verify the Mini App shows the correct pending or failed state and does not publish an unconfirmed profile.

**Acceptance Scenarios**:

1. **Given** an enable operation is in progress, **When** the exit or bridge has not acknowledged it, **Then** the UI shows pending and subscriptions do not expose Gaming.
2. **Given** an operation fails, **When** the administrator retries it, **Then** the same location and VPS are reused and the operation remains idempotent.

### Edge Cases

- The exit accepts the new Hysteria2 configuration but bridge application fails; Gaming must stay unpublished and the operation must expose a retryable failure.
- Bridge revocation succeeds but exit-side listener/firewall cleanup fails; the old profile must remain rejected, and the UI must show cleanup pending rather than enabled.
- Ordinary Amsterdam route application must remain independently confirmed while Gaming is pending or disabled.
- A subscriber refresh races with a toggle; stale cache content must not reintroduce a revoked Gaming credential.
- The exit becomes unhealthy during enable or use; Gaming must remain pinned to Amsterdam and must not silently route to another exit.
- Re-enable after disable must issue a new Gaming credential so an old downloaded profile cannot become valid again.
- Toggling Amsterdam must not change the in-progress Germany VPS operation or existing Warsaw Gaming capability.

## Requirements

### Functional Requirements

- **FR-001**: An administrator MUST be able to enable or disable Gaming independently for an existing exit/location from the Mini App without creating or replacing a VPS.
- **FR-002**: Enabling Gaming on Amsterdam MUST configure and verify the exit-side Hysteria2 capability and the bridge route before publishing the profile.
- **FR-003**: The ordinary Amsterdam profile and its route MUST remain available while Gaming is being enabled or disabled.
- **FR-004**: A published Gaming profile MUST use Hysteria2 from client to bridge and bridge to the selected Amsterdam exit; it MUST not fall back to a different exit.
- **FR-005**: When Gaming is disabled, refreshed subscriptions MUST omit the profile and previously issued Gaming credentials MUST be rejected after the bridge confirms runtime revocation.
- **FR-006**: Re-enabling Gaming MUST not reactivate credentials revoked by an earlier disable operation.
- **FR-007**: The Mini App MUST show pending, confirmed, and failed states based on exit configuration and bridge runtime acknowledgements.
- **FR-008**: Subscription cache behavior MUST prevent stale cached responses from restoring a revoked Gaming profile and MUST expose newly enabled Gaming after confirmation.
- **FR-009**: Gaming toggles MUST be scoped to one location; enabling or disabling Amsterdam MUST leave Warsaw and unrelated locations unchanged.
- **FR-010**: The profile MUST appear in the existing subscription alongside ordinary profiles, use a gaming icon and country-only label, and use the same Amsterdam exit as the ordinary Amsterdam profile while that exit is healthy.
- **FR-011**: Applying a toggle MAY cause a short VPN reconnection, as accepted by the administrator, but the operation MUST not intentionally stop the service or require a full production redeployment.

### Key Entities

- **Exit Gaming capability**: Whether an existing exit can accept the Gaming Hysteria2 transport, with separate desired and applied state.
- **Gaming route credential**: A per-subscriber credential for the Gaming profile, bound to one location and exit.
- **Gaming toggle operation**: An idempotent administrator action that configures or removes the capability and tracks remote and runtime acknowledgement.
- **Subscription generation**: A revision that allows cached subscription responses to reflect confirmed route capability changes.

## Success Criteria

### Measurable Outcomes

- **SC-001**: After a confirmed enable, every refreshed subscription for an eligible subscriber contains exactly one Amsterdam Gaming profile and the ordinary Amsterdam profile.
- **SC-002**: After a confirmed disable, refreshed subscriptions contain zero Amsterdam Gaming profiles and a previously issued Gaming credential fails a new authentication attempt.
- **SC-003**: Enabling or disabling Amsterdam Gaming creates zero VPS instances and does not change Warsaw Gaming availability.
- **SC-004**: The ordinary Amsterdam profile remains present and usable throughout a Gaming toggle, apart from the short reconnect during runtime application.
- **SC-005**: An A/B measurement is accepted only when both profiles are verified to use the same Amsterdam exit and the same test target; Speedtest's automatically selected server location alone is not treated as exit identity.

## Assumptions

- The toggle is administrator-controlled and global for all subscribers of that location.
- Amsterdam refers to the current main exit and its existing VPN location; no additional VPS is needed.
- Hysteria2 remains the Gaming transport; ordinary VLESS/XHTTP/TLS remains unchanged.
- A brief reconnect during runtime application is acceptable; ordinary traffic must not remain disabled after the operation completes.
- Performance regression investigation is separate and must finish before this feature is enabled in production. This feature does not claim that Hysteria2 is faster.
- The Germany VPS operation already initiated by the administrator is outside this feature and will not be cancelled or altered by it.
