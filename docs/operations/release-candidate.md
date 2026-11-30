# Release candidate assembly and verification

How to assemble an unpublished release candidate and check a clean download of
it (REL04 [#149](https://github.com/i-got-this-faa/device-audit/issues/149)).
Nothing here tags, uploads or publishes. A verified candidate has intact, signed
bytes. It is not a release approval. Release authorization (REL01
[#68](https://github.com/i-got-this-faa/device-audit/issues/68)) and the owner's
explicit go-ahead are separate and come first.

## Assemble

On a trusted host, from a checkout with `go` (the toolchain `go.mod` pins),
`git`, `openssl` and Python 3.12+, for an exact reviewed commit with no release
tag:

```sh
make release-candidate REVISION=<40-character-commit> CANDIDATE=release-candidate \
  SIGNER_CERT=release.crt SIGNER_KEY=release.key \
  PYTHON=<venv python>
```

`REHEARSAL=1` replaces the signer variables with a throwaway key for a dry run;
the manifest records `rehearsal_signer: true`. The command refuses an existing
output directory, a missing signer and a commit that already has a release tag.

| File | Content |
| --- | --- |
| `controller/controller-linux-amd64`, `controller/relay-linux-amd64` | Reproducible Go builds from the exported commit |
| `endpoint/device-audit-windows-amd64.zip`, `provenance.json`, `provenance.p7s` | The [Windows package](../../packaging/windows/README.md) from `packaging/windows/build.py`, with the provenance signed by the release signer |
| `model/model-candidate.tar` | Training spec, ML05 and promotion policies and the held-out report. Its manifest entry records the ML05 verdict; a model that fails is not installable |
| `contracts/chain-contracts.tar`, `contracts/wire-contracts.tar` | The Solidity registry, commitment encoding and release policy; the wire schemas and fixtures |
| `candidate-manifest.json`, `candidate-manifest.p7s`, `signer.crt` | Commit, every artifact's size and SHA-256, schema and endpoint state versions, attached evidence digests, open gates, and a detached CMS signature over the manifest |
| `RELEASE-NOTES.draft.md`, `INSTALL.md` | Drafted tested-platform, migration, rollback and limitation notes, and install steps. Both are digest-bound by the signed manifest |

Attach evidence the candidate rests on with `--evidence NAME=FILE` on the
script (for example the `make server-requalify` report). Only its digest is
recorded; read the report, the tool does not judge it.

## Stage and verify a clean download

```sh
python3 tools/release-candidate/release_candidate.py stage release-candidate --to staging
make release-candidate-verify CANDIDATE=staging SIGNER_SHA256=<pin> REVISION=<commit>
```

Staging is a new directory with mode `0700`. Get the commit and the SHA-256 of
the DER release certificate from the release owner through a channel other than
the download. `verify` copies the candidate into an empty directory, then checks
from that copy that:

- the signer certificate matches the pin, is currently valid, and the manifest
  signature verifies; the manifest names the same commit and pin;
- the manifest does not claim publication, a tag or authorization, and no
  release tag exists at the commit in the repository you run it from;
- every artifact matches its signed size and digest, and no file is unlisted or
  a symbolic link;
- the endpoint provenance signature, archive digest, commit and package entries;
- `INSTALL.md` and the draft notes match the signed manifest, `INSTALL.md` names
  the commit and only files in the bundle, and it covers every required artifact.

Exit `0` is verified, `1` refused, `2` usage. `--require-private` also refuses a
source readable by group or others.

## Limits

Staging is a local directory. A download from a remote private store, its access
control and transport are not exercised. The install steps are checked for
consistency with the bundle, not run on a Windows endpoint or a deployed
controller. The verifier checks signatures and digests, not whether the software
is correct or qualified; the [requalification guide](release-requalification.md)
and the validation records cover that. Signing keys stay with the release owner;
a rehearsal key proves only the mechanics.
