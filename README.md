# Domain-bound credentials for zkLogin

Extending [**zkLogin**](https://arxiv.org/abs/2401.11735): proving *which institution* issued your account without revealing the account.

[![CI](https://github.com/pedrofuentes79/zklogin-eci/actions/workflows/ci.yml/badge.svg)](https://github.com/pedrofuentes79/zklogin-eci/actions/workflows/ci.yml)

---

## 1. The application

Managing a private key is the main obstacle for users entering the blockchain space: lose the seed phrase and the assets are gone. The usual answer is a custodial service, where a company holds the keys on the user's behalf. That fixes usability at the cost of control, since the custodian is then the party who can move, freeze or lose the funds.

zkLogin keeps the usability and leaves custody with the user. Authentication happens through an account the user already has (Google, Apple, etc.) using the OpenID Connect protocol (OIDC), where the OpenID provider (OP) issues a JWT signed by them that serves as authentication for that user. Only the authentication is delegated, so the provider never holds the user's assets and cannot move them.

The usefulness of ZK is that the JWT does not live on the blockchain itself, since that would expose the user's identity and hand anyone who reads it a credential they can replay.

The wallet embeds an ephemeral public key in the OIDC `nonce`, so Google's signature
transitively certifies that key. The user proves in zero knowledge that they hold a valid JWT,
then signs with the ephemeral key, so one proof covers a whole session.

**Statement (public):** one field element `all_inputs_hash`, committing to the ephemeral public key, `max_epoch`, the address seed, the base64 `iss` (name of the issuer), the JWT header and a hash of the issuer's modulus. 
**Witness (private):** the JWT, its RSA signature, `salt`, `jwt_randomness`.
**Prover:** the wallet, or a delegated service. 
**Verifier:** every Sui validator.

**Proven:** the JWT is validly signed under that modulus; its `nonce` equals
`Poseidon(eph_pk[0], eph_pk[1], max_epoch, jwt_randomness)`; and
`address_seed = Poseidon(kc_name, kc_value, aud, Poseidon(salt))`, binding the address to
the OIDC subject *without* revealing it.

**Trust assumptions:** the provider is trusted for authentication, since it can always mint a
token for its own user. Privacy holds even against the provider, because `salt` hides the
address <-> identity link. Groth16's setup needs one honest participant (Sui ran 111
contributions), and the chain needs a JWK oracle.

## 2. The proof system and framework

**Groth16 over BN254** in **Circom**, proved with **snarkjs** and **rapidsnark**. Groth16
gives a constant-size proof verifiable in
~2 ms, which is what makes verification by every validator affordable; the costs are a
circuit-specific trusted setup and no practical recursion.

The circuit is ~1.05M R1CS constraints: **SHA-2 66%**, RSA big-integer arithmetic 14%. 80%
of the work is re-verifying a 2005-era signature format in field arithmetic.

## 3 and 4: What can be improved and its feasibility.

**Delegation.** Proving is offloaded to a **centralised hosted ZK service**, a liveness
dependency: if it is down, *no user can transact*. The paper criticises Aptos Keyless for
exactly this ("a critical single point of failure"), but has a version of it. However, it
does not claim delegation is necessary: "our results suggest that it may already be practical to instantiate the ZK service locally on certain user devices."

**Extension 1 (implemented): domain-bound credentials.** The deployed circuit can prove
identity but no property of it, since it has no predicate over claim values. One is added
here:
prove that the provider-verified email is at domain D, revealing D but never the email or
the account. §4.6 of the paper raises this use case and sketches deriving the address itself
from the domain portion with no salt, which costs the user a separate account per
affiliation. The normal address is kept here, with a predicate attached to it instead.

Extension 2 (future): the paper's implementation assumes the OpenID provider's public key stays fixed. In reality, providers change their keys on a weekly schedule. This would be implemented in the blockchain rather than the circuit, keeping the circuit's assumption that the key is fixed: the chain stores a window of the latest keys, dropping expired ones for performance.

Extension 3 (future). In order to generate the ZK proof, the prover needs the salt as a private input. The paper presents two modes to handle this salt: one in which the user manages it, and a salt-service variation. However, if the user manages their own salt, they could lose it. Losing the salt does not let anyone authenticate, but it lets them link the Google account to the `zkaddr` on the blockchain, breaking the *Unlinkability* property.
The salt-service handles the salt for the user, generating it every time with a deterministic PRF. This is good for the user, but it means trusting more of the app's backend.
It also leaves a security issue: a malicious OP, or an attacker with access to the user's OP account, could sign arbitrary JWTs and therefore obtain the salt, since JWTs are the way to authenticate. Adding a second factor such as a passkey would close this. On enrollment, a passkey is generated on the user's device (the public key is sent to the app, the private key stays in the device). The salt is generated client-side and sent to the salt-service, which stores it with the passkey's public key. Authentication then runs:
- Normal login as in the paper's protocol: the OP signs a JWT.
- The app requests the salt; the salt-service issues a challenge, the device signs it with the passkey, and the salt is released only if that verifies.

The OP no longer has arbitrary access to the salt, and an attacker holding the user's OP account would also need the passkey.
This has a limitation: if the passkey is lost, the user loses access. Recovery schemes exist for this. Modern passkey providers also allow end-to-end encrypted distribution of passkeys, which are becoming standard, so most users already have them.


## 5. This implementation

The base circuit is **vendored unmodified**. The work presented here is the extension in `circuits-ext/`
plus measurement and test infrastructure. It is in Circom because the circuit it extends is.
Credits in [`ATTRIBUTIONS.md`](ATTRIBUTIONS.md), build and run steps in
[`RUNNING.md`](RUNNING.md).

**Trusted setup.** Sui's production proving key does not match the publicly available circuit
(`nVars` 1,084,854 against 1,020,160), so it cannot be reused here. A separate phase-2
setup was run for this project. Only the key's size affects proving time, so this does not change any measurement.

**The extension.** The vendored circuit stays byte-untouched; the derived copy's entire delta
is a committed patch that `scripts/check-ext-diff.sh` verifies has not drifted. Three things
make it sound: `kc_name` pinned to `"email"` (so the predicate applies to the intended claim, and `email_verified` is in force); a leading `@` on the domain (without it `attacker@evil-uba.ar` proves `uba.ar`); and `domain_F` folded into `all_inputs_hash` (without it a `@gmail.com` proof re-presents as `@uba.ar`).

**The encoder.** Mysten's `jwtutils.ts` died with the repo, so the JWT→signal mapping was
re-implemented from the circuit source. The circuit works directly on the *base64* text, slicing a
window per claim and permitting bit offsets 0, 2 or 4 only (`scripts/jwt-encoder.js`). A published
encoder exists in `kzero-xyz/kzero-service`, which was found afterwards. No originality is
claimed for the mapping itself.

**Testing** The encoder is validated against ground truth: a fixture known to
satisfy the circuit embeds the original JWT, so all ~40 signals are re-derived and required
to match exactly. Base circuit: completeness, a proof that fails against a different statement,
and ten tamperings each rejected by exactly the constraint that should catch it. 
Extension: completeness, a domain swapped without re-deriving the hash, the `evil-uba.ar` look-alike, a missing `@`, an inconsistent `domain_length`.

The inherited fixture, a real expired Google token, was replaced with a synthetic JWT signed by a locally generated keypair.

## 6. Performance

3 reps after an untimed warm-up on an **AMD Ryzen 5 2600** (2018 six-core desktop, 12
threads, 15.6 GB, Linux). Baseline: the paper's Table 3 on a 16-vCPU / 64 GB instance.

| stage | backend | mean | sd | peak RSS | paper |
| --- | --- | ---: | ---: | ---: | ---: |
| witness | `circom-cpp` | 696 ms | 1 ms | 251 MB | 550 ms |
| witness | `snarkjs-wasm` | 5.24 s | 57 ms | 369 MB | |
| prove | `rapidsnark` | 4.82 s | 70 ms | 979 MB | 2.10 s |
| prove | `snarkjs-node` | 35.8 s | 106 ms | **8,908 MB** | |
| verify | `snarkjs-node` | 680 ms | 10 ms | 222 MB | 2.04 ms |

Proof: 3 BN254 group elements and one public signal, serialising to 700 to 800 bytes of JSON
depending on which prover writes it. Native local proving is **5.52 s end-to-end**, which is
**2.0× the hosted service** on a seven-year-old CPU; the all-JavaScript path is 41.0 s.

The verification figure here times `snarkjs groth16 verify` as a command, so most of it is Node
startup and key loading, while the paper times the routine inside a live validator. What
matters for a validator is that the pairing check is constant time whatever the circuit size.

**Cost of the extension.** Domain binding adds **1,889 constraints (+0.17%)**. Its time cost
is below the measurement resolution: paired back-to-back runs give +2.7% for rapidsnark proving but
**−2.9% for verification**.

**Memory is the binding resource.** snarkjs peaks at **8.9 GB**, rapidsnark at **979 MB** for
the same circuit, a 9× gap that matches the 1.19 GB the paper reports for its own service.
Under a hard 4 GiB budget (`bench/memory-budget.sh`) snarkjs is OOM-killed while rapidsnark
completes, and snarkjs succeeds at 12 GiB, so the budget is what fails it. The cost belongs
to the prover implementation, and the circuit itself fits in under a gigabyte. Others have
measured roughly this ratio on comparable circuits, and prove circuits of this size
client-side today.

The conclusion: any client able to ship a native binary can generate
its own proofs, and the hosted prover becomes optional for it.

Raw measurements: [`bench/results/`](bench/results/).

