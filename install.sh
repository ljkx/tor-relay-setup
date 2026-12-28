#!/usr/bin/env bash
# Install tor-relay-setup from a GitHub release, verified.
#
#   curl -fsSLO https://raw.githubusercontent.com/ljkx/tor-relay-setup/main/install.sh
#   less install.sh && sudo bash install.sh
#
# Downloads the release archive for this CPU, checks it against SHA256SUMS,
# verifies the build-provenance attestation when the GitHub CLI is logged in,
# and installs /usr/local/bin/tor-relay-setup. Nothing else is changed.
#
# Environment:
#   TOR_RELAY_SETUP_VERSION  release tag to install (default: newest stable release)
#   PREFIX                   install prefix (default: /usr/local)
set -Eeuo pipefail

REPO="ljkx/tor-relay-setup"
PREFIX="${PREFIX:-/usr/local}"

say() { printf '\033[1;35m==>\033[0m %s\n' "$*"; }
die() {
  printf '\033[1;31merror:\033[0m %s\n' "$*" >&2
  exit 1
}

for tool in curl sha256sum tar install; do
  command -v "$tool" > /dev/null 2>&1 || die "$tool is required"
done

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) die "unsupported CPU $(uname -m); Tor's apt repository only builds amd64 and arm64" ;;
esac

version="${TOR_RELAY_SETUP_VERSION:-}"
if [[ -z "$version" ]]; then
  # Newest stable release, from where github.com/.../releases/latest redirects
  # to (.../releases/tag/v1.2.3). The API would answer too, but it allows only
  # 60 requests per hour and IP address, which shared servers use up.
  latest=$(curl -fsSLI --retry 3 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest") \
    || die "could not look up the newest release of ${REPO}"
  version="${latest##*/}"
fi
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "unexpected version '${version}'"

archive="tor-relay-setup_${version#v}_linux_${arch}.tar.gz"
base="https://github.com/${REPO}/releases/download/${version}"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

say "Downloading tor-relay-setup ${version} (${arch})"
curl -fsSL --retry 3 -o "${work}/${archive}" "${base}/${archive}"
curl -fsSL --retry 3 -o "${work}/SHA256SUMS" "${base}/SHA256SUMS"

say "Verifying SHA256SUMS"
# Select the archive's line by exact file name: a prefix match would also
# pick up "<archive>.sbom.json", which is not downloaded.
sum_line=$(awk -v f="$archive" '$2 == f || $2 == "*" f' "${work}/SHA256SUMS")
[[ -n "$sum_line" ]] || die "${archive} is not listed in SHA256SUMS"
(cd "$work" && printf '%s\n' "$sum_line" | sha256sum --check --quiet -) \
  || die "checksum mismatch for ${archive}; do not install it"

if command -v gh > /dev/null 2>&1; then
  say "Verifying build provenance with gh attestation verify"
  status=0
  gh attestation verify "${work}/${archive}" --repo "$REPO" > /dev/null || status=$?
  case "$status" in
    0) ;;
    # gh's exit code for "log in first"; usual under sudo, where root has no login.
    4) say "GitHub CLI is not logged in; skipping the attestation check (checksum verified)" ;;
    *) die "attestation verification failed for ${archive}" ;;
  esac
else
  say "GitHub CLI not found; skipping the attestation check (checksum verified)"
fi

tar -xzf "${work}/${archive}" -C "$work" tor-relay-setup
install -D -m 0755 "${work}/tor-relay-setup" "${PREFIX}/bin/tor-relay-setup"
say "Installed ${PREFIX}/bin/tor-relay-setup $("${PREFIX}/bin/tor-relay-setup" version | awk '{print $2}')"
printf '\nNext:\n  tor-relay-setup --dry-run     # look around, changes nothing\n  sudo tor-relay-setup          # guided setup, or the console on an existing relay\n'
