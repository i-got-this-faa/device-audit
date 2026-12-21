# Device names v1

The device name is a mutable, deployment-wide unique label. Device URLs,
evidence, receipts, key bindings and history continue to use the permanent
`device_id`. The label does not change the system hostname, installer prefix
or inventory group. Avoid personal information in names.

## Enrollment

A new [installer enrollment](enrollment-installer-v1.md) uses the installer's
`device_prefix`. An optional ID of 1 to 31 lowercase ASCII letters, digits
or interior hyphens follows the prefix and a hyphen. For example, prefix
`lab-a` and ID `front-desk` request `lab-a-front-desk`.

The controller reserves an explicit name on the live bootstrap token. An
unavailable name returns HTTP 409 `device_name_taken` before spending a new
installer use. A retry with the same keys can update or clear the request
before admission. Expired, superseded and consumed tokens hold no reservation.
After admission, retrying or repairing preserves the current name.

Omitting the name requests automatic numbering at admission. Numbers start
at 001 for each deployment and prefix, continue past 999, and skip names
already assigned or reserved. Installers with the same prefix share a sequence.
An automatic number stays counted after a rename. A custom ID such as 500
does not advance the sequence. The name and enrollment commit together.
The controller can return the current name in the optional
`X-Device-Audit-Device-Name` header on admission or receipt recovery. This
display hint is separate from the stored receipt.

## Administrator changes

Send `PUT /console/api/devices/{id}/name` with a fresh administrator session,
the console origin, CSRF token and `Content-Type: application/json`.
Use the complete new label, including any desired prefix. Names are 1 to 64
lowercase ASCII letters, digits or interior hyphens.

```json
{"schema_version":"device-audit.device-name-update.v1","name":"reception-pc"}
```

A successful change or an unchanged name returns HTTP 200.

```json
{"schema_version":"device-audit.device-name.v1","device_id":"lab-a-00112233445566778899","name":"reception-pc"}
```

Invalid requests return 400, unknown devices 404, and assigned or reserved
names 409 with reason `device_name_taken`. The controller records the latest
actor and change time. A device enrolled before migration 039 or with an
administrator-issued bootstrap token can receive its first label here.
