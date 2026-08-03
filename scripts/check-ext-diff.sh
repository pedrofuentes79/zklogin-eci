#!/usr/bin/env bash
# Keep the derived circuit's delta from the vendored original explicit and auditable.
#
# circuits-ext/zkLoginDomainMain.circom is a copy of the vendored, third-party,
# twice-audited circuits/zkLoginMain.circom with our domain extension applied. A
# reviewer should not have to diff 400 lines by eye to see what we touched, and
# we should not be able to change the vendored logic without it showing up.
#
# So the exact diff lives in circuits-ext/domain-extension.patch, committed. This
# script regenerates it and fails if it has drifted.
#
#   bash scripts/check-ext-diff.sh          # verify
#   bash scripts/check-ext-diff.sh --update # regenerate after an intentional change
set -uo pipefail

cd "$(dirname "$0")/.."

ORIG=circuits/zkLoginMain.circom
DERIVED=circuits-ext/zkLoginDomainMain.circom
PATCH=circuits-ext/domain-extension.patch

if [[ ! -f "$ORIG" || ! -f "$DERIVED" ]]; then
  echo "missing $ORIG or $DERIVED" >&2
  exit 1
fi

# The derived file lives one directory deeper, so its include paths differ
# mechanically. Normalise that away so the patch shows only real changes.
NORM=$(mktemp)
trap 'rm -f "$NORM" "$NORM.new"' EXIT
sed 's|include "\.\./circuits/helpers/|include "helpers/|' "$DERIVED" > "$NORM"

# Stable labels: the temp file's name would otherwise change the patch every run.
diff -u --label "$ORIG" --label "$DERIVED" "$ORIG" "$NORM" > "$NORM.new"

if [[ "${1:-}" == "--update" ]]; then
  mv "$NORM.new" "$PATCH"
  echo "wrote $PATCH"
  exit 0
fi

if [[ ! -f "$PATCH" ]]; then
  echo "missing $PATCH — run: bash scripts/check-ext-diff.sh --update" >&2
  exit 1
fi

if diff -q "$PATCH" "$NORM.new" >/dev/null; then
  added=$(grep -c '^+' "$PATCH" || true)
  removed=$(grep -c '^-' "$PATCH" || true)
  echo "OK: derived circuit matches the committed patch (+$added / -$removed lines)"
  exit 0
fi

echo "FAIL: the derived circuit no longer matches $PATCH" >&2
echo "Review the drift below, then re-run with --update if it is intended." >&2
diff -u "$PATCH" "$NORM.new" | head -40 >&2
exit 1
