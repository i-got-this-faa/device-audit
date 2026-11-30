# Bounded report exports, WEB11 #131

Record for [issue #131](https://github.com/i-got-this-faa/device-audit/issues/131),
building on [WEB09 #125](console-audit-lifecycle-125.md) and
[WEB10 #129](console-chain-verification-129.md).

## What was built

- `GET /console/exports/devices/{device}/lifecycle[?window_days=N]` returns a
  JSON attachment with the device's recommendation, sustainability and
  longevity sections, methodology versions, cited evidence and manifests.
- `GET /console/exports/audit-manifests[?device_id=...&limit=N]` returns a fleet
  audit report: manifests with live verification, receipt (anchor) state,
  verification scope, endpoint-truthfulness state and evidence references.
- Both routes require an administrator session, like the pages they mirror, and
  reuse the page view builders, so the export and browser view share one source.
- A download link was added to the lifecycle page and the manifests list.

## Limits

| Limit | Value | Behaviour |
| --- | --- | --- |
| Query keys | `device_id`, `limit` (fleet); `window_days` (device) | any other or repeated key is 400 |
| Devices selected | 25 | more is 400 |
| Manifests | 50, `limit` 1 to 50 | extra manifests set `truncated` and a notice |
| Document size | 2 MiB | refused with 413, never cut |

## Evidence

`go test ./internal/controller/auth/ -run ConsoleExport` and
`go test ./apps/web-console/` cover: viewer and anonymous denial, malformed
and over-limit queries, verification status and receipt fields present,
`truncated` on a low limit, an unrelated device selection returning nothing and
no evidence references, no key material or evidence bytes in the output, and
all manifests marked `expired` once the clock passes retention.

## Not tested

- Against a real PostgreSQL controller or a browser: tests use the in-memory
  lifecycle fixture behind the real HTTP routes.
- A deployment with thousands of manifests: the list is read in full before
  the limit applies. The 50-manifest cap bounds the output, not the read.
- Per-device authorization beyond the administrator role, because the console
  has only viewer and administrator roles today.
- Receipt state shows the manifest's anchor state; live chain verdicts are not
  re-queried per export.
