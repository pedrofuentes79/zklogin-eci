# Benchmark methodology

## What we measure

Per `(circuit size, stage, backend)`: wall-clock time over N repetitions after one
untimed warm-up, reported as mean and sample standard deviation. Stages are
witness generation, proving, and verification. Proof and public-signal sizes are
recorded from the artefacts on disk.

## Backends

| backend | what it is | why it is here |
| --- | --- | --- |
| `circom-cpp` | circom's generated C++ witness calculator | what a native client would ship |
| `snarkjs-wasm` | circom's generated WASM witness calculator | what a browser client runs today |
| `rapidsnark-native` | iden3 rapidsnark, C++ with x86-64 assembly | the prover the paper itself used |
| `snarkjs-node` | snarkjs Groth16 prover, pure JavaScript | the portable/browser path |

Comparing rapidsnark against snarkjs is the point, not a confound: the paper
measured rapidsnark on a cloud instance and then concluded that *browser* proving
is impractical. Separating "native vs WASM" from "laptop vs server" is exactly
the question.

## Baseline

Table 3 of zkLogin (CCS 2024), on a GCP `n2d-standard-16` (16 vCPU, 64 GB):

| | |
| --- | --- |
| witness generation | 550.05 ± 22.42 ms |
| proof generation (rapidsnark) | 2.10 ± 0.15 s |
| end-to-end proof | 2.78 ± 0.25 s |
| verification (Apple M1 Pro) | 2.04 ms |
| ZK service peak RAM | 1.19 GB (3-month production high-water) |

Their end-to-end figure includes input marshalling and DoS-prevention work that
our harness does not perform, so it is not a like-for-like sum of their own
witness and proving numbers. We compare stage-by-stage where possible and flag
the end-to-end comparison as approximate.

## Known measurement hazards, and what we do about them

**Background load.** An early run of this benchmark was contaminated by an
unrelated runaway process holding 11.8 GB of RAM, which inflated the snarkjs
proving figure roughly four-fold (4 min vs 57 s on a re-run). Memory pressure
matters far more than CPU contention here, because the 635 MB proving key must
stay resident. Before each measurement run we check that no other large process
is resident, and we record `mem_total_gb` alongside every result.

**Warm-up.** The first invocation pays for page-cache misses on the proving key.
The harness performs one untimed warm-up per `(stage, backend)` before the timed
repetitions.

**Paired comparison for the extension.** Comparing the base and domain-bound
circuits is only meaningful if both are measured under the same machine
conditions. Our first attempt compared an extension run against a baseline taken
40 minutes and one trusted setup earlier, and produced a +5.6% proving delta
against a +0.17% constraint delta — a discrepancy far larger than the circuit
change can explain, and therefore evidence about the machine rather than about
the circuit. Groth16 proving cost scales with constraint count and domain size,
both of which are essentially unchanged here (2^21 for both circuits), so any
delta materially above ~0.2% should be treated as drift until reproduced
back-to-back. Deltas quoted in the report come from consecutive runs.

**Peak RSS.** This is a headline measurement, not a footnote: memory, not time,
is what excludes a prover from constrained clients.

An earlier draft framed this around WebAssembly's 4 GiB address-space limit.
That was a category error and has been removed. snarkjs's Groth16 prover is
JavaScript, not WASM — `ffjavascript`'s `BigBuffer` allocates chunked 1 GiB
`Uint8Array`s on the V8 heap, deliberately sidestepping per-buffer limits, and
the WASM parts (wasmcurves) handle only small field-arithmetic windows. The
binding constraint is therefore the JS heap and the per-tab budget, not the
wasm32 address space. We also do not claim browser proving is *impossible* at
this scale: Nova Aadhaar measured a browser completing a 1,115,080-constraint
prove in 40 s at 9.6 GB peak.

An earlier version of the harness used
`getrusage(RUSAGE_CHILDREN).ru_maxrss`, which is a running maximum over every
child the process has ever reaped. It cannot attribute memory to a single run,
and produced identical figures for every backend in a group. We now use
`os.wait4`, which returns the rusage of the specific child waited on, giving that
process's own high-water mark.

Caveat on the ceiling claim: we compare a *native* prover's resident set against
the WASM32 limit. That is an inference about what a WASM build would need, not an
observation of a browser failing. A direct in-browser measurement would be
stronger and is listed as out-of-scope future work.

**Verification timing.** Our verify figure is dominated by Node.js process
startup (~600 ms), so it is not comparable to the paper's 2.04 ms, which measures
the verification routine alone inside a running Sui validator. We report our
number for completeness and do not claim it contradicts theirs.

**Trusted setup.** We use our own phase-2 ceremony, not Sui's production key,
because the public circuit mirrors do not match the circuit that key was
generated for (see `ATTRIBUTIONS.md`). Proving time depends on circuit size, not
on which ceremony produced the key, so this does not affect the comparison.

## Reproducing

```bash
npm install
scripts/fetch-artifacts.sh          # powers of tau
npm run build                       # compile at production size
npm run setup                       # phase-2 setup (~9 min, ~635 MB)
RAPIDSNARK=/path/to/prover python3 bench/bench.py --reps 5 \
    --rapidsnark /path/to/prover --label prod --out bench/results/prod.json
python3 bench/summarise.py
```

Raw per-run JSON lands in `bench/results/` and is committed, so the tables in the
report can be regenerated without re-running anything.
