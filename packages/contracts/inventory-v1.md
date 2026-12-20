# Inventory revisions v1

API03 #97 adds separately versioned administrator inventory assertions. The
update and record schemas reuse the unchanged telemetry v2 inventory shape.
These records do not establish endpoint truth or grant networking admission.

An update contains `schema_version: device-audit.inventory-update.v1`,
`device_id`, `expected_revision`, `observed_at`, `source_reference` and
`inventory`. The complete snapshot replaces previous membership. Revision zero
means no prior record; each accepted update increments the revision. Revisions
are integers bounded by 9007199254740991. A stale expected revision conflicts
rather than overwriting another administrator's work.

`inventory.components` is required, with at most 64 entries. Each identified
component has an opaque `id`, `type` and optional `model`. Component IDs must
be distinct within a snapshot. Preserve an actual source identity across
observations; do not derive one from a list position, device ID or model label.
If no component identity is known, use an empty list. This means no identified
components were recorded, not that the device has no hardware. Missing group or
network-segment IDs remain omitted and unknown. A snapshot supports one group
and one segment, as in telemetry v2. It defines no hierarchy, cohort, network
authorization or external asset-system adapter.

A stored record uses `device-audit.inventory-record.v1`, replacing
`expected_revision` with `revision` and adding server-controlled `deployment_id`,
`recorded_at`, `enrollment_sha256`, `actor_issuer` and `actor_subject`. The digest
references the device's original signed enrollment request. The actor comes from
the authenticated console session, never from request fields. The exception is
revision 1 written at admission from the endpoint's signed `hardware` report:
its actor is `device-audit:endpoint` with the device ID as subject, its source
reference is `enrollment:<admission SHA-256>`, and its observation time is the
admission time. An administrator correction appends revision 2. Later endpoint
revisions come from signed telemetry: when a sample's `inventory` changes the
device's inventory, the controller appends a revision with the same endpoint
actor. Hardware reports use `evidence:<sequence>` and preserve administrator
values. Component-only replacements use `evidence:<request SHA-256>` and
preserve corrections until the reported components change. Both preserve
group, network segment and acquisition year (see the
[controller inventory guide](../../internal/controller/inventory.md)).
`source_reference`
is an opaque off-chain observation reference, not a credential or raw log.
Observation time must not be in the future relative to record time; older
observations may be explicitly recorded and remain distinguishable from order
of recording. Timestamps use RFC 3339. No on-chain payload is created.

Updates require administrator authorization, authentication within five minutes
and CSRF/Origin checks; reads require viewer authorization. Unknown or revoked devices cannot receive metadata.
Storage must retain prior revisions and atomically check the expected revision
before appending. An unavailable store must fail closed. A lost commit response
is uncertain; query before retrying, never infer acceptance.

Shared fixtures are registered in `conformance-v1.json`. JSON Schema checks
shape; Go additionally checks duplicate identities and time ordering. Neither
reader verifies administrator authorization or durable storage.

Optional device catalog metadata comprises `manufacturer`, `model`,
`manufacture_year`, `hardware_class`, and `acquisition_year`. Components can
also include `manufacturer`, `manufacture_year`, and an optional catalog
`part_number` (manufacturer part number). Years are 1950–2100
inclusive and acquisition cannot precede manufacture. Supported hardware
classes are `laptop`, `desktop`, `workstation`, `server`, `other`, and
`unknown`. Omit unavailable fields.

Use `NormalizeHardwareLabel` on known catalog labels before constructing an
assertion or signing telemetry. Canonical labels are lowercase ASCII with
single spaces or hyphens between alphanumeric tokens. Use `NormalizePartNumber`
for `part_number`: canonical part numbers are uppercase ASCII tokens (3–64
characters) separated by `.`, `/` or `-`, with at least one letter and one
digit, and a dedicated validator rejects serial, UUID, MAC, long-hex, hardware
bus ID, placeholder, and punctuation-separated bypass shapes. Populate
`part_number` strictly from catalog fields (SMBIOS type 17 `PartNumber` for RAM
and storage `ProductId`/model for disks) and never from generic device names,
PCI vendor/device IDs, battery device names or EDID; reject ambiguous values
rather than guess. Serial numbers, machine names, asset tags, SMBIOS UUIDs and
personal data are forbidden. Lexical validation catches identifier-like values,
but a short identifier or personal name can otherwise resemble a catalog label.
Earlier component model strings retain their original wire format when
`manufacturer`, `manufacture_year`, and `part_number` are all absent. Adding
any of those fields requires a canonical model if a model is supplied.

## Group assignment

A group is a lab or area, such as `crie.lab-1`. A device has at most one, in
the inventory's `group_id`. Two sources set it, and neither asserts hardware:

- An installer created with `group_id` moves each device it admits into that
  group with a revision whose source is `group-assignment:installer`, actor
  issuer `device-audit:installer` and the installer ID as subject. When
  admission reports hardware, that is revision 2, after the device's own
  revision 1. Otherwise the group revision is revision 1.
- An administrator sends `device-audit.device-group-assignment.v1`:
  `{"schema_version", "group_id", "device_ids"}` with 1 to 1,000 distinct
  device IDs. `group_id` is required; an explicit empty `group_id` removes the
  devices from every group, and an omitted or `null` one is refused. Each
  device whose group changes gets a revision with source
  `group-assignment:console` and the administrator as actor. The reply,
  `{"schema_version", "group_id", "changed", "unchanged"}`, counts the devices.

A group move copies the previous revision's hardware, components and
`observed_at`: it observes no hardware, so an endpoint report collected before
the move but received after it still applies, and point-in-time views place
the device in the new group from that observation. A move for a device with no
inventory yet is dated from its enrollment, for the same reason. While a
device's latest revision is such a group-only move, a report collected even
earlier, as from a lagging endpoint clock, still fills the inventory and is
dated at that revision. Endpoint reports after a
move replace the hardware, as they would after the device's own revision.
Only other administrator revisions are corrections that endpoint reports
preserve. The `group-assignment:` source namespace is the controller's: an
inventory update that uses it is refused.

Rolling the controller back past this release needs a database restore from
before the upgrade. An older controller reads a group move as an administrator
hardware correction and would keep its copied hardware over later endpoint
reports. It would also rebuild the rollup days that migration 038 queues with
fixture readings included, and the current controller does not rebuild them
again.
