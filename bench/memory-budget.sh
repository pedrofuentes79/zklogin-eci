#!/usr/bin/env bash
# Does a 4 GiB memory budget actually break proving, or is that only an inference?
#
# Observing "snarkjs peaks at 8.9 GB, which exceeds 4 GiB" argues that a WASM32
# build *would* fail. This script tests the claim causally: give each prover a
# hard 4 GiB memory budget and see which ones still finish.
#
# METHOD. We use cgroup v2 via `systemd-run --user --scope -p MemoryMax=...`,
# with MemorySwapMax=0 so an over-budget process is killed rather than quietly
# swapping. This bounds *resident* memory, which is the quantity a WASM32 linear
# memory bounds.
#
# An earlier version of this script used `ulimit -v` instead. That was invalid:
# it caps total virtual address space, and V8 reserves far more address space
# than it makes resident, so Node segfaulted even at a 12 GiB cap -- far above
# its 8.9 GB working set. The 12 GiB control below exists precisely to catch that
# class of error, and it did. Keep it.
#
# CAVEAT. A cgroup budget is still not a WASM32 linear memory. A browser hits a
# hard allocation failure at 4 GiB; a cgroup OOM-kills. The failure modes differ
# even when the threshold does not, so this demonstrates that the workload
# genuinely requires more than 4 GiB -- not that a particular browser build fails
# in a particular way.
#
#   RAPIDSNARK=/path/to/prover bash bench/wasm32-ceiling.sh
set -uo pipefail

cd "$(dirname "$0")/.."

LIMIT=4G    # the WASM32 address-space ceiling
ROOMY=12G   # comfortably above snarkjs's measured 8.9 GB peak

ZKEY=build/zkLogin_0000.zkey
WTNS=build/witness_synth.wtns
RS="${RAPIDSNARK:-}"

pass() { printf '  \033[32mCOMPLETED\033[0m  %s\n' "$1"; }
fail() { printf '  \033[31mKILLED/FAILED\033[0m  %s\n' "$1"; }

capped() {
  local cap="$1"; shift
  systemd-run --user --scope --quiet \
    -p MemoryMax="$cap" -p MemorySwapMax=0 \
    -- "$@" >/dev/null 2>&1
}

echo "=== control 1: does a 4 GiB budget break the runtime by itself? ==="
if capped "$LIMIT" node -e 'const a=new Array(1e7).fill(1); console.log(a.length)'; then
  pass "Node allocates and runs under a 4 GiB budget"
else
  fail "Node cannot run at all under 4 GiB -- proxy invalid, stop"
  exit 1
fi

echo
echo "=== snarkjs (JavaScript prover) under 4 GiB ==="
if capped "$LIMIT" npx snarkjs groth16 prove "$ZKEY" "$WTNS" \
      build/p_cap.json build/pub_cap.json; then
  pass "snarkjs proved within 4 GiB -- claim (B) is WRONG, revise the report"
  SNARKJS_4G=ok
else
  fail "snarkjs cannot prove within 4 GiB"
  SNARKJS_4G=killed
fi

echo
echo "=== control 2: snarkjs under 12 GiB (above its 8.9 GB peak) ==="
if capped "$ROOMY" npx snarkjs groth16 prove "$ZKEY" "$WTNS" \
      build/p_roomy.json build/pub_roomy.json; then
  pass "snarkjs proves with headroom -- so the 4 GiB failure is the budget, not a bug"
  SNARKJS_12G=ok
else
  fail "snarkjs failed even at 12 GiB -- the proxy is unsound, do NOT claim a ceiling result"
  SNARKJS_12G=killed
fi

RS_4G=skipped
if [[ -n "$RS" && -x "$RS" ]]; then
  echo
  echo "=== rapidsnark (native prover) under 4 GiB ==="
  if capped "$LIMIT" "$RS" "$ZKEY" "$WTNS" build/p_rs_cap.json build/pub_rs_cap.json; then
    pass "rapidsnark proves the SAME circuit inside 4 GiB"
    RS_4G=ok
  else
    fail "rapidsnark also failed at 4 GiB"
    RS_4G=killed
  fi
fi

echo
echo "================ verdict ================"
if [[ "$SNARKJS_12G" != ok ]]; then
  echo "INCONCLUSIVE. The 12 GiB control failed, so the instrument is not"
  echo "measuring what we intend. Do not draw a ceiling conclusion."
elif [[ "$SNARKJS_4G" == killed && "$RS_4G" == ok ]]; then
  echo "SUPPORTED. snarkjs needs more than 4 GiB; rapidsnark proves the same"
  echo "circuit within it. The circuit fits a WASM32 budget -- the JavaScript"
  echo "prover's working set is what does not."
elif [[ "$SNARKJS_4G" == ok ]]; then
  echo "REFUTED. snarkjs fits in 4 GiB; the memory argument does not hold."
else
  echo "PARTIAL. See individual results above."
fi
