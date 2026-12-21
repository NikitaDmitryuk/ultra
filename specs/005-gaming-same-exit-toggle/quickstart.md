# Quickstart: validate same-exit Gaming toggle

## Preconditions

- Use a dedicated test deployment and an existing Amsterdam-like exit with normal XHTTP/TLS service.
- Do not create a replacement VPS as part of this test.
- Confirm the separate bridge CPU/throughput regression is fixed before any production rollout.
- Keep one existing Gaming-capable location available to prove that toggling Amsterdam does not affect it.

## Enable

1. Confirm the location is `disabled` and ordinary Amsterdam profiles are applied.
2. Record current VM inventory and ensure no quote/create operation is pending for this toggle.
3. Use the Mini App button to enable Gaming for Amsterdam.
4. Observe the operation through `enabled`; do not treat the initial accepted response as completion.
5. Refresh one subscriber's existing subscription. It must contain ordinary Amsterdam and one Gaming · Netherlands profile.
6. Confirm runtime status maps both profiles to the same Amsterdam exit ID. Check both exit-side and public Gaming health.
7. Compare protocol performance on the same user/device and same manually selected test target. Do not compare tests that auto-select different Speedtest servers.

## Disable and revoke

1. Save one previously issued Gaming credential for a test user.
2. Use the Mini App button to disable Amsterdam Gaming and observe the pending state.
3. After the operation reports `disabled`, refresh the subscription and verify the Amsterdam Gaming profile is absent.
4. Reconnect using the saved old Gaming credential and verify the bridge rejects it.
5. Verify the ordinary Amsterdam profile remains available and the other Gaming location remains published.

## Failure paths

- Make the test exit SSH/configuration step fail; verify Gaming remains unpublished and the ordinary profile stays available.
- Make bridge apply acknowledgement fail after exit preparation; verify the UI reports failed/pending and does not claim Gaming is active.
- Fail exit-side cleanup after bridge revocation; verify the old credential remains rejected and the UI does not claim complete cleanup.
- Retry and verify the existing exit is reused, the generation fence ignores stale completion, and no new provider instance is created.

## Release evidence

Record before/after bridge and exit CPU, memory, route IDs, subscription content generation, and fixed-target throughput/RTT/jitter. A test is not a valid protocol comparison if effective exits or test targets differ. Do not deploy while the unrelated 10x throughput regression remains unresolved.
