---
name: release
description: "Release ecsctx to PyPI after a change is merged to main. Use when someone says release, publish, cut a version, bump ecsctx, ship to PyPI, or asks why a merged fix is not on PyPI yet, or where a release PR goes."
---

# Releasing ecsctx

Merging a fix or feature PR to `main` does **not** publish anything. A release is two more steps: a manual
workflow run that prepares the version, and a second PR that merges the version bump into `main`. The
merge of that second PR is what tags and publishes. Source of truth: the header comment and jobs of
`.github/workflows/release.yml`.

```
fix/feature PR merged to main          version in pyproject.toml is still the old, already-tagged one
   │                                    → the push-triggered "check" job finds the tag, "publish" is skipped
   ▼
1. Actions → Release → Run workflow     branch main, bump patch|minor|major   (job "prepare")
   │   bumps pyproject.toml + ecsctx/__init__.py, writes the CHANGELOG entry from commit subjects,
   │   runs the tests, pushes branch release/vX.Y.Z. "publish" is skipped on this run.
   ▼
2. PR "release: vX.Y.Z"                 release/vX.Y.Z → main; 3 files only (pyproject, __init__, CHANGELOG)
   │   main's ruleset: 1 approving review; the PR author cannot approve their own PR
   ▼
3. merge it                             the push to main has an untagged version → "check" says new
       → "publish" (environment pypi): build, git tag vX.Y.Z, GitHub release, PyPI upload. No manual tag.
```

## Steps

1. **Pick the bump** from the commits since the last tag (`git log $(git describe --tags --abbrev=0)..origin/main --oneline`):
   `fix:` only → `patch`; any `feat:` → `minor`; a breaking API change → `major`.
2. **Run the workflow** on `main`: GitHub → Actions → Release → Run workflow, or
   `gh workflow run release.yml --repo ottuco/ecsctx --ref main -f bump=patch`.
   Wait for job `prepare` to pass; the run summary links the release branch.
3. **Open the release PR** `release: vX.Y.Z` from `release/vX.Y.Z` into `main`, using the repo PR template.
   Check the diff is only `pyproject.toml`, `ecsctx/__init__.py`, `CHANGELOG.md`. If a change is
   user-visible beyond its commit subject, write a one-line release note in the PR body (the CHANGELOG
   entry is generated from commit subjects only). Request a reviewer; a bare `#<ticket>` in the body
   only adds a note to the ticket, it does not move its status.
4. **Approve and merge** (someone other than the author approves).
5. **Verify it shipped**, all three:
   - the Release run for the merge commit is green, with job `publish` run (not skipped);
   - `git ls-remote --tags origin | grep vX.Y.Z` shows the tag on the merge commit;
   - PyPI has it: `curl -s -o /dev/null -w "%{http_code}\n" https://pypi.org/pypi/ecsctx/X.Y.Z/json` prints 200.
     Ask for the version itself: the "latest" JSON (`/pypi/ecsctx/json`) is cached and showed the old
     version for several minutes after the 0.17.6 upload.
6. **Tell the consumers**: post in the ticket's thread that X.Y.Z is on PyPI and who bumps which service
   (draft shown to Ankit first). For the Vault fix this was Connect (Mojtahedi, #163352).

## Gotchas

- "Workflow dispatch failed" in the UI, or HTTP 500 from `gh workflow run`, with GitHub status green:
  the account may not be allowed to dispatch it. On 2026-12-10 `ankitottu` got this and Dacian (`jab3z`)
  ran it. Ask him rather than retrying.
- Do not create the tag or the GitHub release by hand: `publish` does both, and a hand-made tag makes
  `check` skip publishing.
- Do not rename `.github/workflows/release.yml` or the `pypi` environment: PyPI's trusted publisher is
  bound to both.
- The CHANGELOG groups commits by the `feat`/`fix` prefix of their subject, so keep conventional
  commit subjects on squash merges.
- Previous releases to compare with: PR #97 (v0.17.4), PR #98 (v0.17.5), PR #100 (v0.17.6).
