# Quickstart: Consistent VPN Activity in Mini App

## Local visual acceptance

1. Start the synthetic preview from the repository root:

   ```sh
   python3 scripts/preview-bot.py
   ```

2. Open `/preview/admin.html` and navigate to **Люди**, then open a member with a VPN access.
3. Confirm the detail shows both monthly owner traffic and a separately labelled VPN-access activity card.
4. Open **Конфиги** and the same UUID-backed access. Compare the one-minute count, 24-hour count, thresholds, status, and signals with the member path.
5. Append `?activity=zero` to the preview URL for zero activity and `?activity=unavailable` for telemetry failure. `?activity=alert` shows a threshold signal. Verify that only a successful zero is shown as `0` and failures show the unavailable/retry state.
6. Check a narrow viewport and confirm the period labels and access identity remain visible.

The preview uses synthetic data and does not call production services. It serves the same embedded JavaScript and CSS used by the Mini App.

## API contract checks

Run the focused bot tests after implementation:

```sh
go test ./internal/bot -run 'Test.*Leak|Test.*Member'
```

Expected: admin authorization, successful aggregate counts, unavailable telemetry, and member UUID association are covered. If existing tests do not cover the leak endpoint error/success behavior, add focused handler tests before release.
