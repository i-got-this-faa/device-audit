# Release publication and public download verification

How the release owner publishes an already verified candidate and checks the
public download (REL02 [#69](https://github.com/i-got-this-faa/device-audit/issues/69)).
**Nothing in this repository has been tagged or published, and no release is
approved.** [REL01 #68](https://github.com/i-got-this-faa/device-audit/issues/68)
is unsigned and 16 P0 blockers are open, so every command below refuses today.
Read [release candidate](release-candidate.md) first; this guide starts where it ends.

## Gates

`make release-publish-check` evaluates these in order and changes nothing. Any
failure stops it.

1. **REL01 approval.** `make release-approval-verdict` exits 0: zero open P0
   entries, every gate closed, both developers signed at the reviewed commit.
2. **Authorization.** A file the developers write outside this repository,
   binding the exact candidate (below).
3. **Candidate verification.** `release_candidate.py verify` passes from a clean
   copy against the signer pin you obtained through another channel.
4. **Approved notes.** A reviewed file that is not a draft, names the commit and
   tag, has non-empty *Tested platforms*, *Limitations*, *Migration* and
   *Rollback* sections, and makes no unsupported claim (production-ready, patent
   conformance, prediction or privacy guarantees and similar phrases).
5. **Tag.** The tag exists neither locally nor on the remote.

A calendar date, a passing staging run or a rehearsal signer authorizes nothing;
the authorization file has no field for them and unknown fields are refused.

### Authorization file

```json
{
  "schema": "device-audit.release-authorization.v1",
  "commit": "<40-hex candidate commit>",
  "tag": "v1.0.0",
  "signer_sha256": "<64-hex pin>",
  "candidate_manifest_sha256": "<sha256 of candidate-manifest.json>",
  "notes_sha256": "<sha256 of the approved notes file>",
  "authorized_by": ["CierCier", "jR4dh3y"],
  "statement": "what was reviewed and authorized"
}
```

## Publish

```sh
make release-publish-check CANDIDATE=<dir> AUTHORIZATION=<file> NOTES=<file> \
  SIGNER_SHA256=<pin> REVISION=<commit> TAG=v1.0.0 REPO=i-got-this-faa/device-audit
make release-publish ...same variables...     # only after explicit authorization
```

`release-publish` creates an annotated tag, pushes it, creates the GitHub
release with every candidate file as an asset (a path such as
`controller/relay-linux-amd64` becomes `controller__relay-linux-amd64`, because
release assets are flat) and the approved notes as the body. It then downloads the
public assets and notes back and runs the check below. It needs `git` push
rights and an authenticated `gh`.

## Verify a public download

```sh
python3 tools/release-publish/release_publish.py verify-published <candidate> <download dir> \
  --published-notes <body file> --authorization <file> --notes <approved notes> \
  --signer-sha256 <pin> --commit <commit> --tag v1.0.0
```

It fails on any missing or unexpected asset, any digest that differs from the
approved candidate, a manifest signature that does not verify against the pin,
notes that differ from the approved notes, or notes lacking a required section.
A failure after publishing prints `RELEASE INCOMPLETE`: the release is public
but does not match the approval. Nothing is deleted automatically; the release
is not complete until the check passes and both developers decide what to do.

## Limits

The git push, `gh release` calls and the asset download are exercised only with
a fake runner in `make release-publish-test`; they have never run against
GitHub. The notes check is a structure and phrase check, not a review of whether
the statements are true. The installed steps and the physical platform remain as
unqualified as the validation records say.
