# Fleet hierarchy component trends and diagnostic history validation, WEB05 #53

Completes the console hierarchy, component cohort trends, batch recommendation, and diagnostic history views across enterprise, group, network-segment, and single-device scopes (`WEB05 #53`).

## Implemented surfaces

- `GET /console/fleet` (`apps/web-console/fleet.go`, `apps/web-console/templates/fleet.html`, `internal/controller/auth/auth.go`): server-rendered hierarchy view (functional without JavaScript) with progressive client synchronization (`apps/web-console/static/console.js`) against authenticated APIs. Supports `enterprise`, `group`, `network_segment`, and `device` scopes, `component_type`, `group_by`, bounded `window_days` (1–90), bounded `limit` (1–100), and keyset pagination cursors (`after`, `diag_after`).
- `GET /console/api/fleet/devices` and `GET /console/api/fleet/diagnostics` (`internal/controller/fleet_console.go`, `internal/controller/device_state.go`): viewer/admin keyset-paginated JSON APIs backed by PostgreSQL (`device_enrollments`, `inventory_revisions`, `device_evidence`, `diagnostic_assignments`, `diagnostic_results`, `audit_evidence`, `audit_manifest_evidence`), returning `Cache-Control: no-store`, explicit `deployment_id` isolation (`403` on mismatch), empty-group markers (`empty_group: true`), missing inventory/group/segment/component-model accounting, and per-assignment plus page-level `(device_id, sha256)` evidence deduplication.
- `/console/devices/{device}` (`apps/web-console/inventory.go`, `apps/web-console/templates/inventory.html`): optionally queries `DeviceInventoryReader` (`LatestDeviceInventory`) to display durable `inventory_revisions` (`group_id`, `network_segment_id`, components, missing-model flags) and links directly to `/console/fleet` scopes, `/diagnostics`, and `/lifecycle`.
- Component cohorts & batch recommendations (`POST /console/api/fleet/component-cohorts`, `POST /console/api/fleet/component-batch-recommendations`): admin-only trend panels link deduplicated evidence directly to `/console/devices/{id}/diagnostics`, `/console/devices/{id}/lifecycle`, and `/console/audit-manifests/{manifest}`. Viewer sessions see an explicit access-denied panel and are blocked (`403`) at the API boundary without exposing cohort payloads.

## Verification coverage

| Check | Scope verified | Test |
| --- | --- | --- |
| Role, scope, filter, missing metadata & empty-group rendering | Viewer denied cohorts (`0` loader calls), wrong `deployment_id` `403`, invalid query `400`, store outage `503`, device detail inventory | `TestFleetViewRolesScopesDeduplicationAndValidation`, `TestDeviceInventoryDetailHierarchyAndLinks` (`apps/web-console`) |
| PostgreSQL hierarchy, pagination, dedup & API auth | Real PostgreSQL `inventory_revisions`, bounded cursor pagination, empty groups, missing inventory/segment/model metadata, deduplicated duplicate diagnostic SHA-256s, manifest links, `401`/`302`/`403`/`404` | `TestFleetConsoleHierarchyPaginationMetadataDeduplicationAndAuth` (`internal/controller`) |
| Auth routing & anonymous refusal | Anonymous redirect and role guards for `/console/fleet` | `TestConsoleFleetRoutesAuthorizationAndPagination` (`internal/controller/auth`) |
| Chromium browser acceptance | Viewer + admin OIDC login, real authenticated `/console/api/fleet/*` calls across enterprise, group, network-segment, and device scopes, cursor pagination, missing metadata, empty group, viewer denied `403` POST/wrong deployment, 1280px & 320px zero-overflow layout, and no-JS rendering | `TestConsoleBrowser` (`apps/web-console/tests/browser.mjs` & `apps/web-console/tests/fleet_browser.mjs`) |

## Limitations

- `TestConsoleBrowser` drives Chromium against the synthetic OIDC provider and `browserFleetFixture` running the real `packages/lifecycle` cohort and batch evaluators in-memory; real PostgreSQL persistence and HTTP authorization are verified separately in `internal/controller` (`TestFleetConsoleHierarchyPaginationMetadataDeduplicationAndAuth`).
- Calibrated fleet batch thresholds, external asset-system exports (`WEB11 #131` / `#138`), and production IdP integration remain outside `#53`.
