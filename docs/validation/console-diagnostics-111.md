# Console diagnostic request, cancel and results, WEB08 #111

Issue `#111` lets the browser request an allowlisted diagnostic, cancel it and
follow its durable status and results through the controller. Design:
[web console README](../../apps/web-console/README.md#diagnostics).

## Evidence

| Case | Evidence |
| --- | --- |
| Real store, signer and middleware | `TestConsoleDiagnosticsRequestCancelAndFollowDurableStatus` (PostgreSQL) posts the console forms through `NewAPI` with the real auth service, diagnostic repository and Ed25519 key. The request is signed with the console's fixed bounds and records the administrator. |
| Duplicate submission | The same form resubmitted redirects with `already-requested` and leaves one assignment; the same ID with a changed component is 409. A repeated cancel is idempotent. |
| Cancel | A pending cancel is terminal at once and never dispatched; a leased cancel becomes `cancel_requested` and reaches the device at its next poll. Finished work (409, "already finished"), expired work (409) and another device's assignment (404) are refused. |
| Expired assignment | After the deadline the page shows `expired`, offers no cancel form and refuses a cancel. |
| Failed probe | A device-signed `failed` result shows "Probe failed" and says it is not a device fault finding. |
| Offline completion | A result finished before the deadline and submitted after it shows `succeeded`, "Reported after deadline" and its evidence reference. |
| Denied actions | Anonymous, viewer (403), stale administrator session (403) and missing CSRF (403) create nothing. An unlisted probe with a `command` field, an extra `budget` field, an unoffered window, a shell-like component ID and a non-console ID are refused (400) with an error notice. Unknown devices are 404, revoked devices 409. |
| Renderer | `apps/web-console/diagnostics_test.go` covers every status label, cancellable rows, late reports, viewer pages without forms or tokens, not-configured, empty, not-found, invalid cursor, unknown parameter or notice and store outage, form parsing and refusal mapping. |
| Browser | `make browser-check` (Chromium 158.0.8127.36 locally) has a viewer read the page with no form and get 403 on a direct POST. An administrator requests a system-errors probe, reloads without resubmitting, replays the form (one assignment), is refused a shell probe, cancels it, follows a lease to `cancel_requested`, a failed probe and a late report, is refused cancelling finished work, and checks 320 px overflow. A screenshot is written to `artifacts/console/diagnostics-mobile.png`. |

## Limits

- The browser suite uses an in-memory assignment store with the same state rules, not PostgreSQL. The PostgreSQL path is covered through the real handlers with `httptest`, not a browser.
- The page does not refresh by itself; reload to follow status.
- Probe output is shown only as signed evidence references (ID, size, SHA-256); evidence bytes are not fetched or rendered.
- No physical endpoint ran a console-requested probe in this change.
