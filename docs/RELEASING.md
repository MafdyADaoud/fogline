# Releasing Fogline

Pushing a `vX.Y.Z` tag runs [`.github/workflows/release.yml`](../.github/workflows/release.yml):

1. **Build:** static Linux binaries (x86_64 and Arm64 musl), macOS (Apple silicon and Intel) and Windows. Each native binary runs `--version` and `demo` first.
2. **SBOM:** one CycloneDX SBOM for the `fogline` binary across all platforms.
3. **Sign and publish:** `SHA256SUMS.txt`, keyless Cosign signatures and a GitHub build attestation for every file, then a GitHub Release. Tags starting `v0.` or containing `-` are marked as pre-releases.
4. **Publish to crates.io:** waits for approval in the `crates-io` environment, checks that the tag matches the crate version, then publishes `fogline-core`, `fogline-git`, `fogline-parse`, `fogline-store` and `fogline` (the CLI) in dependency order.

## One-time setup (maintainer)

1. On crates.io, create an API token with the `publish-new` and `publish-update` scopes, limited to the crates `fogline` and `fogline-*` (the pattern `fogline-*` alone doesn't cover the CLI crate `fogline`).
2. In the repository settings, create an environment named `crates-io`:
   - **Required reviewers:** yourself.
   - **Deployment branches and tags:** *Selected branches and tags*, with one tag rule `v*`. Only release-tag runs can then use the environment, so no branch or pull request run can ever read the token.
   - **Environment secret:** `CARGO_REGISTRY_TOKEN` = the token from step 1.
3. Add a tag ruleset for `v*` (Settings → Rules → Rulesets → New tag ruleset) that restricts creation, update and deletion to you. Tags trigger releases, and AI agents that push with your account must not create them.
4. After the first release, consider switching to crates.io Trusted Publishing, which needs no long-lived token. Its first release has to be published with a token.

## Each release

1. Merge the release PR: version bump in `Cargo.toml` and a dated `CHANGELOG.md` section.
2. Optional dry run: **Actions → Release → Run workflow** on `main`. It builds, signs and attests `dev-<sha>` files and publishes nothing.
3. Tag and push: `git tag -s v0.1.0 -m "Fogline v0.1.0" && git push origin v0.1.0`.
4. Approve the `Publish to crates.io` job when it asks.
5. Check the release page, then install from it on a clean machine (`docs/assets/quickstart.tape` records the README GIF).
