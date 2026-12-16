#!/usr/bin/env bash
# Checksum and publish the release archives for the pushed tag with GitHub CLI.
set -euo pipefail

assets_dir="${1:?usage: ci/release.sh ASSETS_DIR}"
tag="${GITHUB_REF_NAME:?GITHUB_REF_NAME must name the pushed release tag}"
version="${tag#v}"
platforms=(linux-x64-gnu linux-x64-musl linux-arm64-gnu linux-arm64-musl)

assets_dir="$(cd "$assets_dir" && pwd)"
files=()
checksum_lines=()
for platform in "${platforms[@]}"; do
  archive="warp-rs-${version}-${platform}.tar.gz"
  if [[ ! -f "${assets_dir}/${archive}" ]]; then
    echo "::error::Missing release archive: ${archive}" >&2
    exit 1
  fi
  files+=("${assets_dir}/${archive}")
  checksum_lines+=("$(cd "${assets_dir}" && sha256sum -- "${archive}")")
done

# Keep the checksum list in a stable order and relative to the archive names.
printf '%s\n' "${checksum_lines[@]}" | LC_ALL=C sort -k2 > "${assets_dir}/SHA256SUMS"
cat "${assets_dir}/SHA256SUMS"
files+=("${assets_dir}/SHA256SUMS")
: "${GH_TOKEN:?GH_TOKEN must be set to publish the release}"

if gh release view "${tag}" >/dev/null 2>&1; then
  echo "Release ${tag} already exists; replacing its assets."
  gh release upload "${tag}" "${files[@]}" --clobber
else
  args=(--verify-tag --generate-notes --title "${tag}")
  if [[ "${version%%+*}" == *-* ]]; then
    args+=(--prerelease)
  fi
  gh release create "${tag}" "${files[@]}" "${args[@]}"
fi
