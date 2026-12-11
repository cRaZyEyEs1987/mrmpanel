#!/usr/bin/env bash
# mrmpanel bootstrap installer — downloads a release tarball from GitHub and
# runs the real installer (scripts/install-full.sh) from that source tree.
#
# Usage:
#   curl -fsSL https://mrmpanel.hostingandstuff.online/install.sh | sudo bash -s -- --all
#   sudo bash install.sh --web --mariadb
#
# Version selection:
#   default                 newest GitHub release tag (reproducible)
#   MRMPANEL_VERSION=0.3.12 pin an exact release (also for rollback: re-run with --force)
#   MRMPANEL_VERSION=main   bleeding-edge development branch
#   MRMPANEL_ARCHIVE_URL    fully custom tarball URL (development/mirrors)
set -euo pipefail

GITHUB_REPO="${MRMPANEL_GITHUB_REPO:-cRaZyEyEs1987/mrmpanel}"
MRMPANEL_VERSION="${MRMPANEL_VERSION:-latest}"
WORKDIR="${TMPDIR:-/tmp}/mrm-bootstrap-$$"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'
log()  { echo -e "${GREEN}[mrmpanel]${NC} $*"; }
warn() { echo -e "${YELLOW}[mrmpanel]${NC} $*"; }
err()  { echo -e "${RED}[mrmpanel]${NC} $*" >&2; }
die()  { err "$*"; exit 1; }

cleanup() { rm -rf "$WORKDIR" 2>/dev/null || true; }
trap cleanup EXIT

[[ $(id -u) -eq 0 ]] || die "Run as root: curl -fsSL https://mrmpanel.hostingandstuff.online/install.sh | sudo bash -s -- --all"

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --connect-timeout 30 --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  die "Need curl or wget to download the package"
fi

# Minimal server images sometimes lack tar/gzip.
ensure_extract_tools() {
  local need=()
  command -v tar >/dev/null 2>&1 || need+=(tar)
  command -v gzip >/dev/null 2>&1 || need+=(gzip)
  [[ ${#need[@]} -eq 0 ]] && return 0

  [[ -f /etc/os-release ]] || die "Cannot detect OS to install: ${need[*]}"
  # shellcheck source=/dev/null
  . /etc/os-release
  log "Installing missing tools: ${need[*]} (${ID:-unknown})"

  case "${ID:-}" in
    almalinux|rocky|rhel|centos|fedora)
      if command -v dnf >/dev/null 2>&1; then
        dnf -y install "${need[@]}" </dev/null || die "Failed to install ${need[*]} via dnf"
      elif command -v yum >/dev/null 2>&1; then
        yum -y install "${need[@]}" </dev/null || die "Failed to install ${need[*]} via yum"
      else
        die "Need dnf or yum to install: ${need[*]}"
      fi
      ;;
    ubuntu|debian)
      apt-get update -y </dev/null || die "apt-get update failed"
      DEBIAN_FRONTEND=noninteractive apt-get install -y "${need[@]}" </dev/null \
        || die "Failed to install ${need[*]} via apt"
      ;;
    *)
      die "Unsupported OS '${ID:-unknown}' — install manually: ${need[*]}"
      ;;
  esac

  hash -r 2>/dev/null || true
  command -v tar >/dev/null 2>&1 || die "tar still missing after package install"
}

resolve_latest_tag() {
  # Prefer the tags API: a pushed tag is enough to release — no need for a
  # manually-created release notes page. Fall back to the releases/latest
  # redirect (no rate limit) if the API is unavailable.
  local tag loc
  tag="$(curl -fsSL --connect-timeout 15 \
    "https://api.github.com/repos/${GITHUB_REPO}/tags?per_page=100" 2>/dev/null \
    | sed -n 's/.*"name"[[:space:]]*:[[:space:]]*"\(v\?[0-9][0-9.]*[0-9]\)".*/\1/p' \
    | sort -V | tail -1)"
  if [[ -n "$tag" ]]; then
    echo "$tag"
    return 0
  fi
  loc="$(curl -fsSI -o /dev/null -w '%{redirect_url}' --connect-timeout 15 \
    "https://github.com/${GITHUB_REPO}/releases/latest" 2>/dev/null || true)"
  if [[ "$loc" =~ /tag/(v?[0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    echo "${BASH_REMATCH[1]}"
    return 0
  fi
  return 1
}

ensure_extract_tools

# Resolve which ref to install.
ref=""
case "$MRMPANEL_VERSION" in
  latest)
    if resolve_latest_tag >/tmp/mrm-tag.$$ 2>/dev/null && [[ -s /tmp/mrm-tag.$$ ]]; then
      ref="$(cat /tmp/mrm-tag.$$)"
      log "Latest release: ${ref}"
    else
      warn "Could not resolve latest release tag — falling back to main branch"
      ref="main"
    fi
    rm -f /tmp/mrm-tag.$$ 2>/dev/null || true
    ;;
  main|master)
    ref="main"
    ;;
  *)
    # Normalize 0.3.12 -> v0.3.12 (tags are v-prefixed)
    ref="${MRMPANEL_VERSION#v}"
    ref="v${ref}"
    ;;
esac

if [[ -n "${MRMPANEL_ARCHIVE_URL:-}" ]]; then
  ARCHIVE_URL="$MRMPANEL_ARCHIVE_URL"
elif [[ "$ref" == "main" ]]; then
  ARCHIVE_URL="https://codeload.github.com/${GITHUB_REPO}/tar.gz/refs/heads/main"
else
  ARCHIVE_URL="https://codeload.github.com/${GITHUB_REPO}/tar.gz/refs/tags/${ref}"
fi

mkdir -p "$WORKDIR"
cd "$WORKDIR"

log "Downloading mrmpanel (${ref:-custom archive}) from GitHub…"
fetch "$ARCHIVE_URL" mrmpanel.tar.gz \
  || die "Download failed: $ARCHIVE_URL
Check the version exists: https://github.com/${GITHUB_REPO}/releases"

# Sanity: the tarball must look like the mrmpanel source tree.
if ! tar -tzf mrmpanel.tar.gz 2>/dev/null | grep 'scripts/install-full.sh' >/dev/null; then
  die "Downloaded archive does not contain scripts/install-full.sh — wrong source?"
fi

log "Extracting…"
tar -xzf mrmpanel.tar.gz
SRC_DIR="$(find . -maxdepth 1 -type d -name 'mrmpanel-*' | head -1)"
[[ -n "$SRC_DIR" && -f "$SRC_DIR/scripts/install-full.sh" ]] \
  || die "Extracted archive missing install-full.sh"

log "Starting installer…"
cd "$SRC_DIR"
exec bash scripts/install-full.sh "$@"
