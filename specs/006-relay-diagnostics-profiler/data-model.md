# Data Model: Relay Diagnostics Profiler

## DiagnosticCapture

One bounded capture managed in process memory; no database row is created.

| Field | Type | Constraints | Meaning |
|---|---|---|---|
| `id` | UUID string | Server generated, immutable | Opaque operation identifier |
| `kind` | enum | `cpu`, `trace`, `block`, `mutex`, `network` | Capture mode |
| `state` | enum | `running`, `completed`, `cancelled`, `failed`, `expired` | Current lifecycle state |
| `started_at` | timestamp | UTC | Start time |
| `finished_at` | timestamp, optional | UTC | Completion/cancellation time |
| `duration_seconds` | integer | CPU: 10/30; trace/block/mutex: 5/10; network: 10/30/60 | Actual bounded window |
| `interface_name` | string, optional | Required only for `network`; validated against local interfaces | Interface sampled by the host |
| `artifact_size_bytes` | integer | `0..configured_max` | Size of a completed profile artifact |
| `error_code` | enum, optional | Safe stable codes only | Operator-facing failure reason |
| `expires_at` | timestamp, optional | UTC | Artifact and metadata expiry |

## ProfileArtifact

Temporary file owned by the diagnostics manager, named from the server-generated capture ID and stored only below its private directory. No API accepts an artifact path. CPU and trace use standard Go formats. Block and mutex artifacts are ZIP archives containing two standard pprof snapshots to isolate the capture interval. The relay unlinks each owner-only file immediately after opening it; its descriptor keeps the contents available until deletion or process exit. File permission is owner-only; files are removed on expiry and shutdown.

## NetworkSample

Time-stamped aggregate receive/transmit counter values for one validated Linux interface. Samples contain no IP addresses, packets, payload, member IDs, or route tags.

## Lifecycle invariants

- At most one runtime recorder is active. Network sampling also shares the single capture slot for predictable resource bounds.
- Only completed captures with unexpired artifacts can be downloaded.
- Cancellation, failure, expiry, and process shutdown remove temporary files and restore runtime sampling settings.
- Stale capture metadata is never restored across process restart.
- Each artifact is capped at 32 MiB, total retained artifacts at 64 MiB, and retention at 10 minutes.
