# Attributions and Provenance

This project extends **zkLogin** (Baldimtsi, Chalkias, Ji, Lindstrøm, Maram, Riva, Roy,
Sedaghat, Wang — ACM CCS 2024, [arXiv:2401.11735](https://arxiv.org/abs/2401.11735)).

None of the Circom circuit code in `circuits/` is our own work. It is vendored, unmodified,
from the sources below. Our contribution is everything in `scripts/`, `test/`, `bench/`, and
the report in `README.md`.

## 1. The zkLogin circuit (`circuits/`)

Originally published by **Mysten Labs** as `MystenLabs/zklogin-circuits`. That repository
returns HTTP 404 as of 2026-08-01, so we vendored it from a public mirror:

| | |
|---|---|
| Source | https://github.com/kr1983/zklogin-circuit |
| Retrieved | 2026-08-01 |
| License | GPL-3.0 (Circom and circomlib are GPL; this repo inherits it) |

Per the upstream `circuits/helpers/rsa/README.md` and the original `ATTRIBUTIONS.md`, the
circuit itself incorporates third-party code:

- **RSA verification** (`circuits/helpers/rsa/`) — from
  [doubleblind-xyz/double-blind](https://github.com/doubleblind-xyz/double-blind/tree/master/circuits).
  The hardcoded PKCS#1 v1.5 padding check (lines 94–124 of `rsa.circom`) is from
  [zkp-application/circom-rsa-verify](https://github.com/zkp-application/circom-rsa-verify).
- **SHA-256 and string helpers** (`sha256.circom`, `strings.circom`) — derived from
  [TheFrozenFire/snark-jwt-verify](https://github.com/TheFrozenFire/snark-jwt-verify),
  significantly modified upstream.
- Upstream states it incorporates fixes and optimizations from audits by **zkSecurity** and
  **OtterSec**.

### Integrity verification we performed

Because we are vendoring from an unofficial mirror, we cross-checked it against a second,
independently maintained mirror ([kzero-xyz/kzero-circuit](https://github.com/kzero-xyz/kzero-circuit)):

1. **Source diff.** The two mirrors differ in three places, all inside
   `circuits/helpers/rsa/`: kzero adds a `long_sub_2` helper and changes two compile-time
   array size declarations (`200`→`100`, `200`→`150`).
2. **These differences cannot affect soundness.** All three sites are Circom `function`
   bodies or `var` declarations. `bigint_func.circom` contains **zero** `template`
   declarations, and the `fp.circom` change is a `var` feeding a witness hint whose
   correctness is separately enforced by the `q`/`r` range-check constraints in `FpMul`.
   Circom `function`/`var` code computes witness values and emits no constraints.
3. **Proof: compiled R1CS is byte-identical.** Compiling both mirrors yields the same
   SHA-256 for `zkLogin.r1cs`:

   ```
   721bde64c73e2c26f32a0ebc5369d33e33dab035a46eea5468cd69529d26d12e
   ```

   Identical constraint systems ⇒ the mirrors are cryptographically equivalent circuits.

We vendored the `kr1983` copy (the one with no local edits). See `circuits/SHA256SUMS.txt`.

### ⚠️ Known discrepancy with the production circuit

The vendored circuit is **not** the exact circuit used in Sui's production ceremony. We
established this by parsing the header of the official proving key:

| | Vendored mirror | Official `zkLogin-main.zkey` |
|---|---|---|
| `nVars` (wires) | 1,084,854 | **1,020,160** |
| non-linear constraints | 1,049,585 | ≤ 1,048,576 (implied) |
| `nPublic` | 1 | 1 |
| Groth16 `domainSize` | would need 2^21 | **2^20** (1,048,576) |

Attempting `snarkjs groth16 prove` with the official zkey and a witness from the vendored
circuit fails with `Invalid witness length. Circuit: 1020160, witness: 1084854`.

The production circuit was evidently tuned to fit *under* the 2^20 boundary; the public
mirrors sit 1,009 constraints *above* it. We could not locate the exact production source
(the Mysten repository is gone and the mirrors predate or postdate it). **We therefore run
our own Groth16 setup rather than reusing the production key**, and report this
reproducibility gap as a finding. The official `zkLogin-main.vkey` is retained in
`official/` as documentation.

## 2. Sample circuit input (`inputs/sample-jwt.json`)

From [kzero-xyz/kzero-circuit](https://github.com/kzero-xyz/kzero-circuit)
(`circuits/input.json`), GPL-3.0. A pre-computed witness input for the production circuit
parameters, saving us from reimplementing the JWT→circuit-input encoder.

## 3. Trusted setup parameters

`ptau/powersOfTau28_hez_final_21.ptau` — the Hermez "Perpetual Powers of Tau" phase-1
output, from https://storage.googleapis.com/zkevm/ptau/. Not our ceremony; circuit-agnostic.

Note this is a *different* phase-1 transcript than the production one, which used
[perpetualpowersoftau](https://github.com/privacy-scaling-explorations/perpetualpowersoftau)
challenge #0081 plus drand #3298000 for bias removal.

## 4. Tooling

circom 2.2.3 (GPL-3.0) · snarkjs 0.7.6 (GPL-3.0) · circomlib (GPL-3.0) ·
rapidsnark (Apache-2.0), used as the native prover baseline.

## License

GPL-3.0, inherited from Circom, circomlib, and the vendored circuit.
