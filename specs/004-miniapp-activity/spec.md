# Feature Specification: Consistent VPN Activity in Mini App

**Feature Branch**: `004-miniapp-activity`

**Created**: 2026-12-18

**Status**: Draft

**Input**: User request to make the information about IP activity consistent when navigating through a Telegram member and through a VPN configuration/access.

## User Scenarios & Testing

### User Story 1 - See the same IP activity from either path (Priority: P1)

An administrator opens a Telegram member and can inspect the recent IP activity of that member's VPN access. The administrator can also open the same access from the configurations view and sees the same activity values and time windows.

**Why this priority**: The current navigation paths show different information, which makes the same access appear to have inconsistent status.

**Independent Test**: Seed one VPN access with known recent-activity counters; open it through the member view and the access/configuration view; compare the displayed values and labels.

**Acceptance Scenarios**:

1. **Given** a member and access with known activity counts, **When** the administrator opens the member details, **Then** the activity card shows the access's unique-IP count for the last minute and last 24 hours.
2. **Given** the same access and unchanged activity data, **When** the administrator opens its configuration/access details, **Then** the same counts, periods, thresholds, and activity status are shown.
3. **Given** activity data cannot be loaded, **When** either view is opened, **Then** the UI shows an unavailable/loading state and does not present a missing value as zero.

### User Story 2 - Understand which identity and time period a value describes (Priority: P2)

An administrator can tell whether a screen describes the Telegram owner or a specific VPN access, and can tell the time window used for each activity count.

**Why this priority**: Clear identity and period labels prevent operators from comparing an owner-level traffic total with an access-level security signal as if they were the same measurement.

**Independent Test**: Open the member and access details on a narrow mobile viewport and verify that ownership/access labels and both time windows remain visible and unambiguous.

**Acceptance Scenarios**:

1. **Given** the member details, **When** activity is displayed, **Then** the UI identifies the associated VPN access whose activity is being counted.
2. **Given** either activity card, **When** the counters are displayed, **Then** each count has its explicit time window and uses the same label on both paths.

## Edge Cases

- The member has no associated VPN access: show an explicit empty state and do not request activity for an absent identity.
- Activity is unavailable or the request fails: show an error/unavailable state, not a zero count or stale value presented as current.
- Counts are zero: show zero only when the activity source returned a successful zero result.
- The same access is opened through both navigation paths while activity changes: each view may refresh independently, but must use the same source, scope, and time-window definitions.

## Requirements

### Functional Requirements

- **FR-001**: The member details view MUST show unique-IP activity for the associated VPN access using the same two periods as the access details view: one minute and 24 hours.
- **FR-002**: The member and access details MUST use the same source, identity scope, labels, thresholds, and suspicious-activity interpretation for those counters.
- **FR-003**: The UI MUST distinguish member/owner-level traffic from VPN-access-level activity.
- **FR-004**: A failed or unavailable activity lookup MUST be distinguishable from a successful zero result.
- **FR-005**: The feature MUST NOT expose raw client IP addresses; the existing interface uses aggregate counts and this feature aligns those counts.
- **FR-006**: The feature MUST NOT add multiple VPN accesses, subscription links, or a new persistent configuration entity.

### Key Entities

- **Telegram member**: The owner identity shown in the member management view.
- **VPN access**: The UUID-backed identity whose traffic and IP-activity signals are measured.
- **IP-activity summary**: Aggregate unique-IP counts for explicit time windows, together with the existing thresholds and suspicious-activity status.

## Success Criteria

### Measurable Outcomes

- **SC-001**: For the same access and source data, both navigation paths display identical one-minute and 24-hour unique-IP counts and the same activity status.
- **SC-002**: Every displayed activity count has an explicit, identical time-window label on both paths.
- **SC-003**: In all tested loading, error, and empty states, unavailable data is never displayed as a successful zero count.
- **SC-004**: Administrators can identify whether each displayed value describes the Telegram member or the specific VPN access without leaving the detail view.

## Assumptions

- The existing activity summary and its one-minute and 24-hour windows are the intended semantics; the feature makes them available consistently from both navigation paths.
- Raw client IP addresses remain out of scope; the current UI exposes aggregate activity counts, not address lists.
- A member currently resolves to the VPN access UUID already shown in member details. The current single-access/single-subscription model remains unchanged.
- The existing Mini App authorization and API security boundaries remain unchanged.
