#!/usr/bin/env bash
# Publish a mrmpanel release.
#
# Distribution is GitHub: install.sh downloads tagged tarballs straight from
# codeload.github.com, so releasing = tagging + pushing. This script no longer
# writes to any web root (the old version clobbered the mirror site's
# index.html — do not resurrect that behavior).
#
# Usage:
#   bash scripts/publish-release.sh            # tag + push HEAD as the version in install-full.sh
#   bash scripts/publish-release.sh --dry-run  # checks only, no tag/push
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DRY_RUN=0
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1

VERSION="$(grep -E '^MRMPANEL_VERSION=' "$ROOT/scripts/install-full.sh" | head -1 | cut -d= -f2 | tr -d '"')"
[[ -n "$VERSION" ]] || { echo "no MRMPANEL_VERSION in install-full.sh" >&2; exit 1; }
TAG="v${VERSION}"

cd "$ROOT"

echo "[release] version=${VERSION} tag=${TAG}"

# Safety checks
[[ -z "$(git status --porcelain)" ]] || { echo "working tree is dirty — commit first" >&2; exit 1; }
[[ "$(git rev-parse --abbrev-ref HEAD)" == "main" ]] || echo "warning: not on main branch"
if git rev-parse "$TAG" >/dev/null 2>&1; then
  echo "tag ${TAG} already exists — bump MRMPANEL_VERSION in scripts/install-full.sh" >&2
  exit 1
fi

echo "[release] running tests…"
if [[ -d panel/.venv ]]; then
  PY=panel/.venv/bin/python
else
  PY=python3
fi
"$PY" -m pytest tests -q 2>/dev/null || {
  echo "tests failed (or pytest missing: pip install pytest)" >&2
  exit 1
}

if [[ "$DRY_RUN" == "1" ]]; then
  echo "[release] dry run — would tag ${TAG} and push"
  exit 0
fi

git tag -a "$TAG" -m "mrmpanel ${VERSION}"
echo "[release] tagged ${TAG}"

echo "[release] pushing main + tag…"
git push origin main
git push origin "$TAG"

if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  echo "[release] creating GitHub release notes…"
  gh release create "$TAG" --generate-notes --title "mrmpanel ${TAG}" && \
    echo "[release] GitHub release published" || \
    echo "warning: GitHub release creation failed — create manually for ${TAG}" >&2
else
  echo "[release] gh CLI missing or not authenticated — skipping GitHub release."
  echo "          Install gh and run 'gh auth login' once to automate this step."
fi
echo "[release] done"
echo
echo "NOTE: install.sh on the download site must match the repo copy."
echo "      Sync it if outdated: sites serve /install.sh statically."
