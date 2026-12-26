# Releasing Fogline

Pushing a `vX.Y.Z` tag runs [`.github/workflows/release.yml`](../.github/workflows/release.yml):

1. **Build:** static Linux binaries (x86_64 and Arm64 musl), macOS (Apple silicon and Intel) and Windows. Each native binary runs `--version` and `demo` first.
2. **SBOM:** one CycloneDX SBOM for the `fogline` binary across all platforms.
3. **Sign:** `SHA256SUMS.txt`, keyless Cosign signatures and a GitHub build attestation for every file.
4. **Install test:** on Ubuntu 22.04, Arm64 Linux, macOS and Windows, using only the release files: check the checksum, unpack, `scan` and `map` this repository's full history. Fails if install to report takes 2 minutes or more (the P1-09 target).
5. **Publish GitHub Release** (tags only). Tags starting `v0.` or containing `-` are marked as pre-releases.
6. **Publish to crates.io** (tags only): waits for approval in the `crates-io` environment, checks that the tag matches the crate version, then publishes `fogline-core`, `fogline-git`, `fogline-parse`, `fogline-llm`, `fogline-platforms`, `fogline-store`, `fogline-flows`, `fogline-mcp` and `fogline` (the CLI) in dependency order. A crate's first publish needs a token with `publish-new`.
7. **Check `cargo install fogline`** (tags only, after publishing): installs the new version from crates.io on a clean Ubuntu runner, retrying while the index catches up, then runs `scan` and `map`.

If GitHub has no free runner for a job (mostly Arm64 Macs), it cancels the job after about 15 minutes. [`release-retry.yml`](../.github/workflows/release-retry.yml) then re-runs it, up to 7 times. After that, or if a job ran and failed, use **Re-run failed jobs** on the run once you know the cause.

## One-time setup (maintainer)

1. On crates.io, create an API token with the `publish-new` and `publish-update` scopes, limited to the crates `fogline` and `fogline-*` (the pattern `fogline-*` alone doesn't cover the CLI crate `fogline`).
2. In the repository settings, create an environment named `crates-io`:
   - **Required reviewers:** yourself.
   - **Deployment branches and tags:** *Selected branches and tags*, with one tag rule `v*`. Only release-tag runs can then use the environment, so no branch or pull request run can ever read the token.
   - **Environment secret:** `CARGO_REGISTRY_TOKEN` = the token from step 1.
3. Add a tag ruleset for `v*` (Settings → Rules → Rulesets → New tag ruleset) that restricts creation, update and deletion to you. Tags trigger releases, and AI agents that push with your account must not create them.
4. After the first release, consider switching to crates.io Trusted Publishing, which needs no long-lived token. Its first release has to be published with a token.

## Each release

1. Merge the release PR: version bump in `Cargo.toml`, `deploy/helm/fogline/Chart.yaml` and the plugins in `apps/`, and a dated `CHANGELOG.md` section.
2. Optional dry run: **Actions → Release → Run workflow** on `main`. It builds, signs, attests and install-tests `dev-<sha>` files and publishes nothing.
3. Tag and push: `git tag -s vX.Y.Z -m "Fogline vX.Y.Z" && git push origin vX.Y.Z`.
4. Approve the `Publish to crates.io` job when it asks.
5. Check the release page, then install from it on a clean machine (`docs/assets/quickstart.tape` records the README GIF).
