# This fork

An independent build of [OpenObserve](https://github.com/openobserve/openobserve) that follows upstream `main` and adds its own features. It keeps the upstream AGPL-3.0 license and notices.

## Branches

- `main` is the fork: upstream `main` plus this fork's features and CI.
- Features land on `main` through pull requests. Each feature documents itself (for example `docs/oidc`).
- Merge pull requests into `main` with a merge commit, never squash or rebase, so upstream history stays intact and each sync merges only new upstream commits.

## CI

Upstream workflows need runners only upstream has, so `upstream-sync.yml` disables every workflow outside its `KEEP` list, including ones a sync brings in. None of upstream's workflows is kept; to run one, add its file name to `KEEP` and `gh workflow enable` it.

| Workflow | Runs | Does |
| --- | --- | --- |
| `fork-ci.yml` | Every pull request and push to `main`, for the areas the change touches | Rust fmt, clippy and the workspace tests; web format, lint, unit tests and Cypress specs; on pull requests, gitleaks over the commits upstream does not have |
| `upstream-sync.yml` | Mondays 03:17 UTC, on demand, and on push to `main` | Merges upstream `main` into the `sync/upstream` pull request (not on push), and disables workflows outside `KEEP` |
| `fork-release.yml` | Every pushed `v*` tag, and on demand for an existing tag | Builds amd64 (`deploy/build/Dockerfile`) and arm64 (`deploy/build/Dockerfile.aarch64`) images and publishes them as one multi-arch tag in `ghcr.io/<owner>/openobserve` |

## Patched dependencies

`vendor/rust-embed-for-web-impl` is crates.io 11.4.1 with one change in `src/embed.rs`: embedded files become byte-string literals instead of one token per byte. Without it the `web` crate needs over 20 GB of memory to compile, which breaks image builds on 16–24 GB machines. When upstream bumps `rust-embed-for-web`, copy the new release and reapply the change, or drop the copy if the release fixes it.

## Editing upstream files

Every edit to an upstream file can conflict at the next sync. Keep feature logic in fork-owned files, and reach it in one of two ways.

- **Hook (the default).** When a feature adds behaviour to an upstream code path, the upstream file gets one to three lines that call a fork-owned module, such as `rbac` or `oidc`. A conflict at a hook shows up at the sync and is quick to resolve.
- **Guarded copy (the exception).** When a feature needs an upstream function with a different database client, lookup key or filter, it may copy that function into a fork-owned file, but only if all three hold:
  1. Reusing it would need a signature or visibility change in the upstream file, not a one-line call.
  2. The function is small: tens of lines, not a handler or a flow.
  3. A test or the compiler fails when the copy and upstream stop matching, apart from the intended difference, and Fork CI runs it on every sync. The test names the upstream function it guards.

  Example: `infra::table::org_users::oidc::list_orgs_by_user_id` reads memberships by user ID through `session_reader` (the primary on PostgreSQL), and `assert_same_orgs` in `src/core/tests/oidc_lifecycle.rs` compares it with upstream's `list_orgs_by_user`.

A copy without its guard is not allowed. Never copy a handler or a flow that upstream keeps changing, such as alert notifications, report rendering or list handlers, because the copy silently misses upstream's fixes; hook into it instead. Each feature's `maintenance.md` lists the upstream files it edits and why.

## Upstream sync

One-time setup: create a fine-grained personal access token for this repository only, with read and write access to Contents, Pull requests and Workflows, and store it as the Actions secret `SYNC_TOKEN`. The default `GITHUB_TOKEN` cannot push upstream's workflow changes, and pull requests it opens do not start CI.

Each run opens or updates the `sync/upstream` pull request. Review it like any other: Fork CI must pass, and check upstream changes to the places your features hook into. Run it now with:

```sh
gh workflow run upstream-sync.yml
```

A conflict fails the run, and its summary lists the files. Resolve it locally and push the branch; the next run updates the same pull request:

```sh
git fetch origin && git fetch upstream main
git switch -C sync/upstream origin/main   # or origin/sync/upstream while its PR is open
git merge upstream/main                   # resolve, test, commit
git push origin sync/upstream
gh pr create --base main --head sync/upstream --fill   # only if no sync PR is open
```

## Releases

Tag a commit on `main` that passed Fork CI, then push the tag:

```sh
git tag -a v2026.11.23 -m "Release 2026.11.23" origin/main
git push origin v2026.11.23
```

The image is published for amd64 and arm64 as `ghcr.io/<owner>/openobserve:<tag>` and `:latest`; the per-architecture images stay as `<tag>-amd64` and `<tag>-arm64`. Upstream's versions keep advancing on `main`, so the tag is this fork's own version, named `vYYYY.MM.DD` after the release date. A second release on the same day adds a counter: `v2026.11.23.1`, then `v2026.11.23.2`. After the first release, check the package's visibility in its settings. Back up the metadata database before deploying a new image.
