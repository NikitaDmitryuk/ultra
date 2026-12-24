# Feature Specification: Relay Diagnostics Profiler

**Feature Branch**: `006-relay-diagnostics-profiler`

**Created**: 2026-12-21

**Status**: Draft

**Input**: User description: "Add an advanced remotely controlled profiler focused on CPU and network use, including function-level diagnosis of latency."

## User Scenarios & Testing

### User Story 1 - Capture bounded function-level profiles (Priority: P1)

An operator starts a short CPU profile or Go execution trace remotely and downloads the result to identify hot functions, scheduling delays, and blocked goroutines.

**Why this priority**: Current performance diagnosis relies on inference. The relay binary already retains Go symbols, so on-demand profiling can produce actionable evidence without adding a public diagnostics listener.

**Independent Test**: Against a local relay test server, an authenticated operator can start one supported profile, observe it complete, download a valid artifact, and see the artifact expire.

**Acceptance Scenarios**:

1. **Given** no diagnostic capture is active, **When** an authenticated operator starts a CPU profile, **Then** the relay records a bounded profile and reports its status and artifact metadata.
2. **Given** a trace is active, **When** another profile start is requested, **Then** the relay rejects it without disrupting the active capture.
3. **Given** a profile has completed, **When** an unauthorized caller requests its artifact, **Then** the request is denied and the artifact is not disclosed.
4. **Given** a profile exceeds its allowed duration or the relay shuts down, **When** cancellation occurs, **Then** the recorder stops and the result is marked cancelled or failed.

### User Story 2 - Diagnose waiting and network behavior (Priority: P1)

An operator captures a short Go execution trace or synchronization profile and samples host network-interface counters to distinguish CPU work from waiting and to compare observed traffic with relay activity.

**Why this priority**: CPU profiles alone do not account for time waiting on network I/O, locks, or scheduler delays. Host counters help verify whether the relay is moving traffic during the sample.

**Independent Test**: A local test induces CPU work, a blocked goroutine, and loopback traffic; the matching profile or network sample reports the relevant activity without recording packet contents.

**Acceptance Scenarios**:

1. **Given** a trace is requested, **When** the bounded capture completes, **Then** its artifact can be opened by Go's trace tooling and has no packet payloads.
2. **Given** a block or mutex profile is requested, **When** sampling ends, **Then** global runtime sampling settings are restored even after cancellation or error.
3. **Given** network sampling is requested, **When** it completes, **Then** it reports interface byte-counter deltas and sample times without payload or per-user data.
4. **Given** a configured interface is missing, **When** network sampling starts, **Then** the operator receives an explicit unavailable status rather than misleading zero traffic.

### User Story 3 - Control and retrieve diagnostics safely (Priority: P1)

An operator uses the existing authenticated admin Mini App to start, inspect, cancel, and retrieve diagnostic captures while the relay continues serving VPN traffic.

**Why this priority**: Remote diagnosis must be practical, but the control surface and artifact handling must not expose diagnostics publicly or allow unbounded resource consumption.

**Independent Test**: Through the authenticated admin Mini App, an operator starts, observes, cancels, and downloads a profile; unauthenticated API calls and public listener scans expose no profiling endpoints.

**Acceptance Scenarios**:

1. **Given** the admin Mini App is authenticated, **When** an operator selects a supported profile and duration, **Then** the API accepts only bounded predefined options and returns an operation identifier.
2. **Given** no profile is active, **When** the operator cancels or removes an expired artifact, **Then** the action is idempotent and reports the resulting state.
3. **Given** the relay restarts or the artifact retention limit expires, **When** status is requested, **Then** stale profile metadata and files are absent.
4. **Given** the relay is serving traffic, **When** a profile is captured, **Then** there is no additional hop or permanent profiling overhead in the VPN data path.

## Edge Cases

- Concurrent start requests must not create concurrent runtime profiles.
- Disk full, temporary-directory permission failure, and artifact-size cap must result in a safe failed capture and restore any modified runtime sampling settings.
- A client disconnect must not leave a profile running past its hard duration.
- Cancellation during CPU, trace, block, or mutex capture must stop the runtime recorder exactly once.
- Network counters may reset or wrap; negative deltas must be reported as counter reset, not converted to traffic.
- Host interface counters are aggregate and must not be presented as per-user, per-exit, or per-process measurements.
- Profile artifacts may reveal function names and runtime activity; all reads and deletes must use the authenticated admin control plane.

## Requirements

### Functional Requirements

- **FR-001**: System MUST expose profiling control only through the existing authenticated admin API and admin Mini App; it MUST NOT add a public pprof listener.
- **FR-002**: System MUST support bounded CPU profiling and Go execution tracing with fixed server-side maximum durations.
- **FR-003**: System MUST support bounded block and mutex profiles, restore runtime sampling settings on every exit path, and allow only one active runtime profile.
- **FR-004**: System MUST sample receive/transmit byte counters for a validated host network interface at a bounded cadence and duration without capturing packets or payloads.
- **FR-005**: System MUST provide status, cancellation, and artifact retrieval for a diagnostic capture, with no caller-controlled filesystem paths.
- **FR-006**: System MUST enforce authentication, one active capture, duration limits, artifact-size limits, retention limits, and rate limits.
- **FR-007**: System MUST remove expired artifacts and metadata after restart and MUST store artifacts with restrictive filesystem permissions.
- **FR-008**: System MUST return explicit errors for unsupported profile kinds, missing interfaces, active-profile conflicts, insufficient disk space, expired artifacts, and failed runtime capture.
- **FR-009**: System MUST report interface-level traffic as aggregate host counters and MUST NOT label it as user or route traffic.
- **FR-010**: System MUST not persist profile output in PostgreSQL or alter normal VPN traffic routing to collect diagnostics.
- **FR-011**: System MUST record profile start, completion, cancellation, and failure in safe operational logs without recording artifact contents or secrets.

### Initial Resource Limits

- CPU capture: 10 or 30 seconds; trace, block, and mutex captures: 5 or 10 seconds.
- Network counter capture: 10, 30, or 60 seconds with one sample per second.
- At most one active capture; at most 32 MiB per artifact and 64 MiB total artifacts.
- Artifact retention: 10 minutes, then automatic deletion.
- Any limit may be lowered if local load testing shows material impact on the relay.

### Key Entities

- **Diagnostic Capture**: One bounded operator-requested profiling or network-sampling operation with a kind, state, start/end timestamps, limits, and safe error code.
- **Profile Artifact**: A temporary CPU, trace, block, or mutex profile associated with a completed capture and protected by the admin API.
- **Network Sample**: Time-stamped aggregate receive/transmit counter values for one validated host interface.

## Success Criteria

### Measurable Outcomes

- **SC-001**: An operator can start, inspect, cancel, and retrieve a supported capture through the authenticated admin Mini App without SSH access.
- **SC-002**: CPU and trace captures stop within one second of their configured hard duration, and only one runtime profile can run at a time.
- **SC-003**: Completed artifacts are deleted within one minute after the configured retention window and never exceed the configured total storage cap.
- **SC-004**: The profiling feature adds no listener and no always-on sampling work to the VPN traffic path.
- **SC-005**: CPU profile artifacts are accepted by `go tool pprof`; trace artifacts are accepted by `go tool trace`; network samples include interval byte deltas and timestamps.

## Assumptions

- The relay runs on Linux and can read network-interface byte counters from standard kernel interfaces.
- The existing loopback-only admin API and authenticated admin Mini App remain the operator control plane.
- The release binary retains Go symbols and DWARF information, as required by the existing performance-hardening decision.
- CPU, execution trace, block, and mutex captures are intended for short diagnosis windows and may perturb a weak server while active.
- Network counters are aggregate host-interface counters; per-user packet or flow inspection is out of scope.
