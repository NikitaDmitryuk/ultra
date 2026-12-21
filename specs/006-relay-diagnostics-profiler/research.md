# Research: Relay Diagnostics Profiler

## R1. Profile collection without a public listener

- **Decision**: Capture profiles in-process using `runtime/pprof` and `runtime/trace`, initiated and retrieved through the existing authenticated loopback Admin API. Do not register `net/http/pprof` or add a new listener.
- **Rationale**: Admin API already binds only to loopback and authenticates API routes. Standard-library recorders can produce function-level CPU profiles and scheduler/blocking traces with no new dependency.
- **Alternatives considered**: Public pprof endpoint rejected because it expands the exposed surface and permits unbounded capture; SSH-only profiles rejected because the operator needs remote control without shell access.

## R2. Capture bounds and storage

- **Decision**: Allow one process-wide runtime capture; use server-owned duration presets, a hard maximum, artifact size and total storage caps, private temporary directory permissions, and automatic expiry. Cancel active capture on shutdown.
- **Rationale**: CPU/trace/block/mutex recording can perturb a 1–2 vCPU server and profile artifacts reveal runtime activity. The bounded single-capture model prevents concurrent global recorders and unbounded disk/memory use.
- **Alternatives considered**: Persisting diagnostics in PostgreSQL rejected because profiles are large, temporary, and unrelated to account state. Caller-selected duration/path rejected because it enables resource exhaustion and path abuse.

## R3. Function and wait diagnosis

- **Decision**: Offer CPU profile for hot function stacks, Go execution trace for scheduling and waiting, and sampled block/mutex profiles for synchronization contention. Restore any changed sampling settings in cleanup paths.
- **Rationale**: CPU profiles reveal where CPU time is spent but do not explain off-CPU delay. Execution trace and synchronization profiles cover complementary causes.
- **Alternatives considered**: CPU-only profiling rejected because it misses blocked goroutines and scheduler delay. Permanent sampling rejected by the low-resource-server constitution.

## R4. Network visibility

- **Decision**: Sample Linux interface RX/TX byte counters at low cadence for a fixed short window and report interval deltas. Label them as aggregate host-interface counters.
- **Rationale**: Interface counters add no packet capture and can show whether the host link is busy while function/trace profiles run. They do not identify per-user or per-flow traffic, so API/UI must state that limitation.
- **Alternatives considered**: Packet capture rejected because payloads and sensitive destinations are unnecessary. Always-on per-stream byte instrumentation rejected until its hot-path cost is measured.

## R5. Artifact format and retrieval

- **Decision**: Keep raw Go profile/trace artifact formats retrievable through an authenticated no-store download endpoint; do not generate flamegraphs on the relay.
- **Rationale**: `go tool pprof` and `go tool trace` can analyze standard Go artifacts offline while keeping CPU, memory, and dependencies off the weak VPS.
- **Alternatives considered**: Relay-side report rendering rejected because it adds work during profiling and duplicates mature local tooling.
