# Data Model: Consistent VPN Activity in Mini App

This feature introduces no persisted entities or schema changes. It presents existing data consistently.

## Telegram Member

- `telegram_id`: owner identity used by the member-management view.
- `uuid`: associated VPN access identity already included in the member response.
- `name`, `active`, and pending status: existing member details; unchanged.

## VPN Access

- `uuid`: identity used for the configuration detail and the activity-summary lookup.
- Monthly traffic and IP-activity metrics remain separate measures and are labelled separately.

## IP Activity Summary

- `concurrent_ips`: distinct IP count over the last minute.
- `concurrent_threshold`: existing alert threshold for the one-minute count.
- `unique_ips_24h`: distinct IP count over the last 24 hours.
- `unique_ips_24h_threshold`: existing alert threshold for the 24-hour count.
- `signals`: existing recent activity signals.
- `suspicious`: existing threshold-derived status.

### Invariants

- Both detail paths request the summary for the same VPN UUID and display the same fields and windows.
- A transport/API failure is not a successful zero count.
- Raw client IP addresses are not included.
- No migration or new persisted relationship is introduced.
