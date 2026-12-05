# Release publication gate and download verification, REL02 #69

Record for [issue #69](https://github.com/i-got-this-faa/device-audit/issues/69).
Tool: `tools/release-publish/release_publish.py`. Guide:
[release publication](../operations/release-publication.md).

**Result: no release was tagged or published, and none can be today.** REL01
#68 is unsigned with 16 P0 blockers open, so `make release-publish-check` refuses
at its first gate (exit 1, checked against the committed record). This change adds the
publication gate and the public-download verifier; the acceptance items about
publishing real artifacts stay open until the release owner runs it after
explicit authorization.

## Plan and acceptance mapping

| Step | Acceptance item | Done by |
| --- | --- | --- |
| 1. Gate publication on `release_approval verdict` | Only after REL01 | Removed on 5 Dec 2026 by owner decision together with the approval checker; `gates()` no longer runs it |
| 2. Require an authorization file bound to the exact candidate and both developers | ...and explicit release authorization | `check_authorization()`: commit, tag, manifest digest, pin, notes digest, developers, statement; unknown fields refused |
| 3. Verify the candidate from a clean copy before anything changes | ...the already verified artifacts | `gates()` runs `release_candidate.py verify` |
| 4. Require approved notes with the four sections and no unsupported claim | ...approved release notes; published notes name tested platforms, limitations, migration and rollback | `check_notes()` |
| 5. Tag, push, create the release with every candidate file as an asset | Tag and publish | `publish --execute` (fake-runner tests only) |
| 6. Download the public assets and notes and compare with the approved candidate | Public digests/signatures match the approved candidate; mismatch blocks completion | `verify_published()` runs automatically after publishing; `RELEASE INCOMPLETE` and exit 1 on any difference |
| 7. Let verify accept exactly the authorized tag | A published release has a tag the candidate verifier refuses | `release_candidate.py verify --allow-release-tag TAG` |

## Checks run

- `make release-publish-test`: 22 tests with a real throwaway signer and openssl, covering a refusal for each gate, a dry run that runs no mutating command, a full fake publish with the exact command order, a corrupted public asset and changed public notes (both block completion), and missing, extra and altered assets.
- `make release-candidate-test`: 26 tests still pass with the new `--allow-release-tag` option.
- `make release-publish-check` with dummy inputs: exits 1 at the approval gate with the full reason list.

## Not tested

- The live `git push`, `gh release create/download/view` calls and a real download over the network. A fake runner stands in; the first real run needs the release owner and may expose option or output differences in `gh`.
- A real release signer and a real approved notes file; the tests use a throwaway signer and synthetic notes.
- Whether the approved notes are true. The check is structural plus a narrow list of claim phrases.
- The `GITHUB` side: release asset size limits, immutable-release settings and whether GitHub normalizes the notes body beyond line endings and trailing newlines.
