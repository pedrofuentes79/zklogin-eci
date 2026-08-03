#!/usr/bin/env bash
# Compile both circuits.
#
#   scripts/build.sh          # base + extension
#   scripts/build.sh base     # just the vendored circuit
#   scripts/build.sh ext      # just the domain-bound variant
#
#   build/      <- circuits/zkLogin.circom            (vendored, unmodified)
#   build/ext/  <- circuits-ext/zkLoginDomain.circom  (with our extension)
set -euo pipefail

cd "$(dirname "$0")/.."

target="${1:-all}"

build_base() {
  echo "==> base circuit (vendored)"
  mkdir -p build
  circom circuits/zkLogin.circom --r1cs --wasm --sym -o build -l node_modules
}

build_ext() {
  echo "==> domain-bound circuit (our extension)"
  mkdir -p build/ext
  circom circuits-ext/zkLoginDomain.circom --r1cs --wasm --sym -o build/ext -l node_modules
}

case "$target" in
  base) build_base ;;
  ext)  build_ext ;;
  all)  build_base; build_ext ;;
  *)    echo "usage: build.sh [base|ext|all]" >&2; exit 2 ;;
esac
