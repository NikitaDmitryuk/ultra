# Implementation Plan: Relay Diagnostics Profiler

**Branch**: `006-relay-diagnostics-profiler` | **Date**: 2026-12-21 | **Spec**: [spec.md](./spec.md)

## Summary

Provide operator-triggered, time-bounded CPU, Go execution trace, synchronization, and network-counter captures through the existing authenticated admin control plane. Keep output temporary, capped, and retrievable without adding a public pprof listener or always-on traffic-path instrumentation.

## Technical Context

**Language/Version**: Go 1.27.5, Linux relay

**Primary Dependencies**: Go standard library (`runtime/pprof`, `runtime/trace`, `net`, `os`); existing Admin API and Mini App

**Storage**: Private temporary files only; no PostgreSQL or persistent application state

**Testing**: Go unit/API tests, Mini App tests, `go tool pprof` and `go tool trace` artifact validation

**Target Platform**: Linux relay on low-resource VPS

**Project Type**: Go relay service with authenticated admin Mini App

**Performance Goals**: Zero always-on profiler sampling and no additional proxy hop; no runtime recorder active outside a requested bounded capture

**Constraints**: One active runtime capture; fixed duration ceilings; bounded artifact size/storage/retention; no profile payloads in logs; interface counters are explicitly host-wide

**Scale/Scope**: One relay process, one authorized operator capture at a time

## Constitution Check

Passes the project gates: the profile route is outside the VPN data path, uses no new dependency or database, and adds no public listener. Capture perturbation is bounded and explicitly visible to the operator. Local overhead and artifact caps must be verified before release.

## Project Structure

### Documentation (this feature)

```text
specs/006-relay-diagnostics-profiler/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/diagnostics.md
└── tasks.md
```

### Source Code (repository root)

```text
internal/diagnostics/       # Capture manager, profile writers, interface counters
internal/adminapi/          # Authenticated start/status/cancel/download endpoints
internal/bot/embed/miniapp/ # Admin diagnostics controls
cmd/ultra-relay/            # Runtime wiring and private artifact directory
```

**Structure Decision**: Keep capture mechanics independent in `internal/diagnostics`; expose them only through the existing loopback `internal/adminapi` and current admin Mini App. The API owns no profile implementation and the diagnostics package receives no user-supplied path.

## Complexity Tracking

No constitution violations. No new dependency, database, listener, or data-path hop.
