# Building and running

Everything below was run on Linux with Node 22+, circom 2.2.3 and snarkjs 0.7.6.

## Setup

```bash
npm install
scripts/fetch-artifacts.sh        # powers of tau, 2.4 GB
```

## Compile

```bash
npm run build                     # both circuits
scripts/build.sh base             # just the vendored circuit  -> build/
scripts/build.sh ext              # just the extension         -> build/ext/
```

The base circuit is 1,049,585 non-linear constraints, the extension 1,050,951.

## Trusted setup

```bash
npm run setup                     # both, about 9 minutes and 635 MB each
scripts/setup.sh ext              # just the extension
```

This is our own phase-2 ceremony, not Sui's. See `ATTRIBUTIONS.md` for why Sui's
production key cannot be reused here.

## Test

```bash
npm test                          # 30 tests
```

Tests that need a proving key skip themselves when one is absent, so this works on
a fresh clone without the 2.4 GB download. That is also how CI runs.

Set `RAPIDSNARK=/path/to/prover` to use the native prover for the tests that prove.

## Prove and verify

```bash
node build/ext/zkLoginDomain_js/generate_witness.js \
     build/ext/zkLoginDomain_js/zkLoginDomain.wasm \
     inputs/synthetic-domain.json build/ext/witness.wtns

npx snarkjs groth16 prove build/ext/zkLoginDomain_0000.zkey \
     build/ext/witness.wtns build/ext/proof.json build/ext/public.json

npx snarkjs groth16 verify build/ext/verification_key.json \
     build/ext/public.json build/ext/proof.json
```

## Inputs

```bash
node scripts/make-synthetic-jwt.js --out inputs/synthetic.json
node scripts/make-synthetic-jwt.js --domain "@example.org" --out inputs/synthetic-domain.json
```

`--domain "@example.org"` proves that exact domain. `--domain ".example.org"` proves
membership of any subdomain of it.

To use a real Google account instead, you need an OAuth client ID and secret from
https://console.cloud.google.com/apis/credentials with `http://localhost:8080` as an
authorised redirect URI:

```bash
node scripts/real-jwt.js login \
     --client-id <ID> --client-secret <SECRET> --domain <DOMAIN>
```

This writes to `real-jwt/`, which is gitignored because the token identifies you.

## Benchmarks

```bash
RS=/path/to/rapidsnark/prover
python3 bench/bench.py --reps 3 --rapidsnark $RS \
        --cpp-witness build/zkLogin_cpp/zkLogin \
        --label base-circuit --out bench/results/base-circuit.json
python3 bench/summarise.py
bash bench/memory-budget.sh        # the 4 GiB budget experiment
```

The native prover is not vendored. Build it from
https://github.com/iden3/rapidsnark. On GCC 15 and later it needs
`-DCMAKE_CXX_FLAGS="-include cstdint"`, and the C++ witness generator in
`build/zkLogin_cpp/` needs `nlohmann/json.hpp` placed on its include path.

Methodology and known measurement hazards: [`bench/METHODOLOGY.md`](bench/METHODOLOGY.md).
