# Mini App Activity Summary Contract

## Existing request

`GET /api/users/{uuid}/leak`

The endpoint is administrator-only. Both the member detail and VPN-access detail use the UUID of the same access.

## Successful response

```json
{
  "concurrent_ips": 2,
  "concurrent_threshold": 5,
  "unique_ips_24h": 4,
  "unique_ips_24h_threshold": 10,
  "signals": [],
  "suspicious": false
}
```

The values are aggregate counts; the response does not return raw client IP addresses. The one-minute count and 24-hour count are computed by the server and must not be relabelled as other periods by the UI.

## Error behavior

- Missing UUID: HTTP 400.
- Missing admin authorization: handled by the existing admin authentication guard.
- Telemetry unavailable: HTTP 503.
- Disabled telemetry backend: HTTP 501.

The UI must preserve the distinction between an error/unavailable response and a successful response with count `0`.

## Compatibility

No endpoint or JSON field changes are part of this feature. The member object already provides the associated UUID.
