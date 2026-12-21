# Quickstart: Relay Diagnostics Profiler

## Local API and lifecycle checks

1. Run the diagnostics and Admin API unit tests with the repository's normal Go test target.
2. Start a test Admin API with a test token and a temporary private artifact directory.
3. Use an authenticated request to list capabilities and start a 10-second CPU capture.
4. Poll status until completed; download the artifact and run `go tool pprof -top ./ultra-relay /tmp/relay.cpu` against a matching unstripped relay binary.
5. Start a short trace, download it, and verify `go tool trace /tmp/relay.trace` can open it.
6. Start a mutex/block capture and verify the ZIP contains both `before.pprof` and `after.pprof`, and the configured sampling mode is restored after normal completion, cancellation, and injected write failure.
7. Sample loopback interface counters while generating local traffic; verify RX/TX deltas and timestamps. Confirm output contains no packet payloads or user/route identifiers.
8. Verify unauthenticated start/status/download requests fail and the test server exposes no `/debug/pprof` route.
9. Verify a second concurrent capture receives `409 capture_active`, hard duration stops a capture, and expired artifacts are deleted.

## Operator workflow

1. Open the authenticated admin Mini App and choose a capture kind and offered duration.
2. Start only one capture, observe its status, then download the artifact before its expiry.
3. Analyze CPU artifacts with `go tool pprof`; analyze trace artifacts with `go tool trace` on a workstation. Interpret network samples as whole-interface counters.
4. Delete the artifact when finished. Do not attach profile output to tracked files or public tickets; it may reveal internal runtime activity.

Profiles intentionally perturb a weak relay for a short window. Start them during a period when that impact is acceptable and compare their timestamps with service throughput/CPU observations.
