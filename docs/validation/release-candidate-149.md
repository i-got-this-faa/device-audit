# Release candidate assembly and verification, REL04 #149

Record for [issue #149](https://github.com/i-got-this-faa/device-audit/issues/149).
Guide: [release candidate](../operations/release-candidate.md). Tool:
`tools/release-candidate/release_candidate.py`.

**Result.** Candidate assembly and clean-download verification work and are
tested. No candidate is a release: the run below used a throwaway rehearsal
signer, the model fails ML05, and nothing was published, tagged or authorized.

## Plan and acceptance mapping

| Step | Acceptance item | Done by |
| --- | --- | --- |
| 1. Build the controller and relay from the exported commit; reuse `packaging/windows/build.py` for the endpoint; archive the model inputs and both contract sets deterministically | Assemble controller, endpoint, model and contract candidate artifacts | `assemble` |
| 2. Record every artifact's size and SHA-256, versions, the ML05 verdict and open gates in one manifest; sign the manifest and the endpoint provenance with the release signer | ...with signatures/provenance | `candidate-manifest.json`, `.p7s`, `endpoint/provenance.p7s` |
| 3. Draft notes and install steps from repository facts (schema and endpoint state versions, the platform matrix, recorded blockers) and bind both to the signed manifest | ...and draft tested-platform, migration, rollback and limitation notes | `RELEASE-NOTES.draft.md`, `INSTALL.md` |
| 4. Copy a candidate to a `0700` staging directory; verify from a fresh copy using an out-of-band pin and commit | A clean download from private staging verifies signatures/digests and install instructions | `stage`, `verify` |
| 5. Refuse tags, publication claims and authorization claims; the tool has no network or push code | No public publication or release tag before REL01 and authorization | `release_tags` checks in `assemble` and `verify`; `test_tool_never_contacts_a_network_or_publishes` |
| 6. Unit-test acceptance and every refusal | Affected failure paths verified | `make release-candidate-test` (26 tests, run in CI) |

## Recorded run

Commit `072b3a2b0d5008ac0fe4ec5ee602f83793c6bf2b` (main after #319), Linux
amd64, Go 1.27.4, Python 3.13, OpenSSL 3. Rehearsal signer.

- `assemble` took about 100 s and produced eight artifacts: controller 51,459,190 B,
  relay 27,751,300 B, endpoint ZIP 31,070,884 B, provenance, model tar (30,720 B)
  and two contract tars.
- `stage` then `verify --require-private` printed seven `ok` lines and exit 0.
- A second `assemble` of the same commit with a new rehearsal key gave identical
  SHA-256 for every artifact. Only `provenance.p7s` differed (CMS signing time).
- Refusals observed on the real candidate: one appended byte in the relay binary;
  a wrong pin; a wrong commit; a manifest edited to `published: true` (signature
  failed); a staging directory with mode 755; and a local `v9.9.9` tag at the commit,
  which both `verify` and `assemble` refused. The tag was deleted afterwards.
- The model entry records ML05 `fail`, matching the [FIX06NR record](endpoint-release-requalification-147.md#unchanged-ml05-evaluation).

## Not tested

- A real release signer, its certificate chain and a pin delivered out of band.
- A remote private staging store: staging is a local directory.
- Executing the install steps on the Windows target or a deployed controller, and
  running the candidate binaries. Verification is static.
- The Windows build ran on Linux cross-compilation; no Windows host rebuilt it.
- Whether the draft notes are right: they are drafts for the owner's review.
