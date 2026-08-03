#!/usr/bin/env bash
# Groth16 phase-2 setup.
#
#   scripts/setup.sh base   # -> build/zkLogin_0000.zkey
#   scripts/setup.sh ext    # -> build/ext/zkLoginDomain_0000.zkey
#   scripts/setup.sh        # both
#
# Takes about 9 minutes and produces a ~635 MB key per circuit.
#
# NOTE ON PROVENANCE: this is *our* ceremony, not Sui's. We cannot reuse Sui's
# production key because the public circuit mirrors do not match the circuit that
# key was generated for -- see ATTRIBUTIONS.md. Only the key's size affects
# proving time, so this does not affect any benchmark, and we make no security
# claim about a single-contributor setup.
set -euo pipefail

cd "$(dirname "$0")/.."

PTAU="${PTAU:-ptau/powersOfTau28_hez_final_21.ptau}"
export NODE_OPTIONS="${NODE_OPTIONS:---max-old-space-size=13000}"

if [[ ! -f "$PTAU" ]]; then
  echo "missing $PTAU -- run scripts/fetch-artifacts.sh" >&2
  exit 1
fi

setup_one() {
  local dir="$1" name="$2"
  if [[ ! -f "$dir/$name.r1cs" ]]; then
    echo "missing $dir/$name.r1cs -- run scripts/build.sh first" >&2
    exit 1
  fi
  echo "==> $name: groth16 setup (slow)"
  npx snarkjs groth16 setup "$dir/$name.r1cs" "$PTAU" "$dir/${name}_0000.zkey"
  echo "==> $name: exporting verification key"
  npx snarkjs zkey export verificationkey "$dir/${name}_0000.zkey" "$dir/verification_key.json"
}

case "${1:-all}" in
  base) setup_one build zkLogin ;;
  ext)  setup_one build/ext zkLoginDomain ;;
  all)  setup_one build zkLogin; setup_one build/ext zkLoginDomain ;;
  *)    echo "usage: setup.sh [base|ext|all]" >&2; exit 2 ;;
esac
