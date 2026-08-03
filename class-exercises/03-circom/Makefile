CIRCUIT := sudoku
WASM    := $(CIRCUIT)_js/$(CIRCUIT).wasm
GEN     := $(CIRCUIT)_js/generate_witness.js
PTAU    := pot16_phase2.ptau
INPUT   ?= tests/valid/solved.json

VALID   := $(wildcard tests/valid/*.json)
INVALID := $(wildcard tests/invalid/*.json)

.PHONY: all build test info prove clean

all: test

# ---- compile ---------------------------------------------------------------
build: $(WASM)

$(WASM) $(CIRCUIT).r1cs: $(CIRCUIT).circom
	circom $(CIRCUIT).circom --r1cs --wasm --sym

info: $(CIRCUIT).r1cs
	snarkjs r1cs info $(CIRCUIT).r1cs

# ---- tests -----------------------------------------------------------------
# tests/valid/*.json   must produce a witness (exit 0)
# tests/invalid/*.json must be rejected      (exit non-zero)
test: build
	@pass=0; fail=0; \
	for f in $(VALID); do \
	  if node $(GEN) $(WASM) $$f /dev/null >/dev/null 2>&1; then \
	    echo "  ok    $$f  accepted"; pass=$$((pass+1)); \
	  else \
	    echo "  FAIL  $$f  should be accepted, was rejected"; fail=$$((fail+1)); \
	  fi; \
	done; \
	for f in $(INVALID); do \
	  if node $(GEN) $(WASM) $$f /dev/null >/dev/null 2>&1; then \
	    echo "  FAIL  $$f  should be rejected, was accepted"; fail=$$((fail+1)); \
	  else \
	    echo "  ok    $$f  rejected"; pass=$$((pass+1)); \
	  fi; \
	done; \
	echo "$$pass passed, $$fail failed"; \
	test $$fail -eq 0

# ---- proving ---------------------------------------------------------------
# The zkey depends on the r1cs, so editing the circuit forces a new setup.
$(CIRCUIT)_final.zkey: $(CIRCUIT).r1cs $(PTAU)
	snarkjs groth16 setup $(CIRCUIT).r1cs $(PTAU) $(CIRCUIT)_0000.zkey
	snarkjs zkey contribute $(CIRCUIT)_0000.zkey $(CIRCUIT)_final.zkey --name="student" -e="more entropy"
	snarkjs zkey export verificationkey $(CIRCUIT)_final.zkey verification_key.json

prove: $(CIRCUIT)_final.zkey $(WASM)
	node $(GEN) $(WASM) $(INPUT) witness.wtns
	snarkjs groth16 prove $(CIRCUIT)_final.zkey witness.wtns proof.json public.json
	snarkjs groth16 verify verification_key.json public.json proof.json

clean:
	rm -rf $(CIRCUIT).r1cs $(CIRCUIT).sym $(CIRCUIT)_js \
	       $(CIRCUIT)_0000.zkey $(CIRCUIT)_final.zkey verification_key.json \
	       witness.wtns proof.json public.json
