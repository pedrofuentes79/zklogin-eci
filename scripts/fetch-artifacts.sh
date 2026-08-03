#!/usr/bin/env bash
# Fetch the large artefacts that are too big to commit.
#
#   scripts/fetch-artifacts.sh [--official]
#
# Downloads the phase-1 powers-of-tau needed for our own Groth16 setup. With
# --official it additionally fetches Sui's production proving key, which we keep
# only as evidence for the provenance discussion in ATTRIBUTIONS.md -- it cannot
# prove for our circuit (wire-count mismatch, see below).
set -euo pipefail

cd "$(dirname "$0")/.."

PTAU_URL="https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_21.ptau"
PTAU_OUT="ptau/powersOfTau28_hez_final_21.ptau"
PTAU_BYTES=2416002200

OFFICIAL_ZKEY_URL="https://media.githubusercontent.com/media/sui-foundation/zklogin-ceremony-contributions/main/zkLogin-main.zkey"
OFFICIAL_ZKEY_OUT="official/zkLogin-main.zkey"
OFFICIAL_ZKEY_BYTES=616454892
OFFICIAL_ZKEY_SHA256=6a78c7d4c33e88f0d1b43b5e3a5ae8e42581de445f32c15d975f347e3ec0bab1

fetch() {
  local url="$1" out="$2" want_bytes="$3"
  mkdir -p "$(dirname "$out")"
  if [[ -f "$out" ]] && [[ "$(stat -c%s "$out")" == "$want_bytes" ]]; then
    echo "==> $out already present and correct size"
    return
  fi
  echo "==> fetching $(basename "$out") ($(( want_bytes / 1024 / 1024 )) MB)"
  curl -# -L -C - -o "$out" "$url"
  local got
  got="$(stat -c%s "$out")"
  if [[ "$got" != "$want_bytes" ]]; then
    echo "size mismatch for $out: got $got, expected $want_bytes" >&2
    exit 1
  fi
}

fetch "$PTAU_URL" "$PTAU_OUT" "$PTAU_BYTES"
echo "    powers of tau: 2^21, Hermez perpetual-powers-of-tau phase 1"

if [[ "${1:-}" == "--official" ]]; then
  fetch "$OFFICIAL_ZKEY_URL" "$OFFICIAL_ZKEY_OUT" "$OFFICIAL_ZKEY_BYTES"
  echo "==> verifying checksum"
  echo "${OFFICIAL_ZKEY_SHA256}  ${OFFICIAL_ZKEY_OUT}" | sha256sum -c -
  cat <<'EOF'

    NOTE: this key CANNOT prove for the circuit in circuits/. Its header declares
    nVars=1020160 and domainSize=2^20, while the public circuit mirrors compile to
    nVars=1084854 and 1049585 non-linear constraints. Attempting to use it fails
    with "Invalid witness length. Circuit: 1020160, witness: 1084854". It is kept
    as evidence for the provenance discussion in ATTRIBUTIONS.md.
EOF
fi

echo
echo "done. next: npm run build && npm run setup"
