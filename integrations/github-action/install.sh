#!/usr/bin/env bash
# Puts a `fogline` binary on PATH: a given one, or a verified GitHub release.
set -euo pipefail

fail() { echo "::error title=Fogline::$1"; exit 1; }

# Git Bash on Windows needs Unix-style paths.
unix_path() { if command -v cygpath > /dev/null; then cygpath -u "$1"; else printf '%s' "$1"; fi; }

repo=fogline-dev/fogline
bin_dir=$(mktemp -d "$(unix_path "$RUNNER_TEMP")/fogline-bin.XXXXXX")

case "$RUNNER_OS" in Windows) exe=fogline.exe ;; *) exe=fogline ;; esac

if [ -n "$INPUT_BINARY" ]; then
  [ -f "$INPUT_BINARY" ] || fail "The \`binary\` input points to \`$INPUT_BINARY\`, which does not exist."
  cp "$INPUT_BINARY" "$bin_dir/$exe"
  chmod +x "$bin_dir/$exe"
else
  [[ "$INPUT_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] ||
    fail "The \`version\` input must be a release tag such as v0.2.0, not \`$INPUT_VERSION\`."
  case "$RUNNER_OS-$RUNNER_ARCH" in
    Linux-X64) target=x86_64-unknown-linux-musl ;;
    Linux-ARM64) target=aarch64-unknown-linux-musl ;;
    macOS-ARM64) target=aarch64-apple-darwin ;;
    macOS-X64) target=x86_64-apple-darwin ;;
    Windows-X64) target=x86_64-pc-windows-msvc ;;
    *) fail "Fogline has no release for $RUNNER_OS $RUNNER_ARCH. Build it and pass \`binary\`." ;;
  esac
  case "$target" in *windows*) ext=zip ;; *) ext=tar.gz ;; esac
  archive="fogline-$INPUT_VERSION-$target.$ext"
  url="https://github.com/$repo/releases/download/$INPUT_VERSION"

  download=$(mktemp -d "$(unix_path "$RUNNER_TEMP")/fogline-download.XXXXXX")
  cd "$download"
  for file in "$archive" SHA256SUMS.txt; do
    curl -fsSL --proto '=https' --retry 3 -o "$file" "$url/$file" ||
      fail "Could not download $url/$file"
  done

  # Exact match on the file name; an archive missing from the list must not pass.
  awk -v name="$archive" '$2 == name' SHA256SUMS.txt > expected.sum
  [ -s expected.sum ] || fail "$archive is not listed in SHA256SUMS.txt"
  # macOS ships a sha256sum without --check.
  if [ "$RUNNER_OS" = macOS ]; then
    shasum -a 256 --check expected.sum
  else
    sha256sum --check expected.sum
  fi || fail "The checksum of $archive does not match SHA256SUMS.txt"

  # The checksum file comes from the same place as the archive. The build attestation shows that
  # Fogline's own release workflow built it.
  if [ "$GITHUB_SERVER_URL" = https://github.com ] && command -v gh > /dev/null; then
    # Releases up to v0.2.0 were built before the repository moved to the fogline-dev organization.
    # Their certificates name the old address for good, and GitHub finds their attestations only
    # through the old owner. Accept that for exactly those versions.
    case "$INPUT_VERSION" in
      v0.1.0 | v0.2.0)
        source=(--owner MafdyADaoud
          --signer-workflow MafdyADaoud/fogline/.github/workflows/release.yml) ;;
      *)
        source=(--repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml") ;;
    esac
    gh attestation verify "$archive" "${source[@]}" ||
      fail "The build attestation of $archive could not be verified"
  else
    echo "::notice title=Fogline::Checksum verified. The build attestation was not checked, because that needs the GitHub CLI and github.com."
  fi

  if [ "$ext" = zip ]; then
    pwsh -NoProfile -Command "Expand-Archive -Path '$archive' -DestinationPath '$(cygpath -w "$bin_dir")'"
  else
    tar -xzf "$archive" -C "$bin_dir"
  fi
fi

"$bin_dir/$exe" --version
if command -v cygpath > /dev/null; then cygpath -w "$bin_dir"; else echo "$bin_dir"; fi >> "$GITHUB_PATH"
