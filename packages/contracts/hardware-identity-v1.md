# Hardware identity v1

An enrolled endpoint sends the [JSON snapshot](hardware-identity-v1.schema.json)
only over the authenticated mesh after learning `hardware_identity_v1`.
The peer binding supplies the device. The controller supplies observation time.
This is a separate inventory record outside telemetry and signed evidence.
See [valid](fixtures/hardware-identity/valid.json) and
[rejected](fixtures/hardware-identity/invalid.json) examples.

The system and each part have required catalog fields. An empty catalog string
means unavailable. Each serial has a value and an empty reason, or null and
one of `not_reported` (source supplied no value), `not_collected` (unavailable
access or unusable input), and `placeholder` (firmware default).
The decoder rejects placeholder values including all zeros, None, Default
string and To be filled by O.E.M., ignoring case and punctuation.

The Go decoder additionally enforces exact unique keys, UTF-8, a 128-byte
limit per free-text field, no controls or outer whitespace, unique IDs with
matching type prefixes and a 512 KiB body limit. At most 128 parts use the
same OS enumeration IDs as telemetry. These IDs can change across boots.
An omitted ID indicates removal only for types absent from `incomplete_types`.
Sort parts by ID and incomplete types lexically before hashing the compact
Go JSON encoding with SHA-256. Never use the digest as authentication.
