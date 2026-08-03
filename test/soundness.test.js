/**
 * Completeness and soundness tests for the zkLogin circuit.
 *
 * Completeness: a witness derived from a well-formed JWT yields a proof that the
 * verifier accepts.
 *
 * Soundness: for each way a prover might try to lie, the constraint system must
 * refuse. In Circom the refusal surfaces as witness generation failing an
 * assertion -- there is no satisfying assignment, so no proof exists to be made.
 * We additionally check the one case that witness generation cannot catch: that
 * a genuine proof does not verify against a different statement's public inputs.
 *
 * These tests need the compiled circuit and a proving key:
 *     npm run build && npm run setup
 * They are skipped (not failed) when those artefacts are absent, so that a fresh
 * clone can run the fast tests without a 2.4 GB download.
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const ROOT = path.resolve(__dirname, '..');
const WASM = path.join(ROOT, 'build', 'zkLogin_js', 'zkLogin.wasm');
const ZKEY = path.join(ROOT, 'build', 'zkLogin_0000.zkey');
const VKEY = path.join(ROOT, 'build', 'verification_key.json');
const INPUT = path.join(ROOT, 'inputs', 'synthetic.json');

const haveCircuit = fs.existsSync(WASM) && fs.existsSync(INPUT);
const haveKeys = haveCircuit && fs.existsSync(ZKEY) && fs.existsSync(VKEY);

const baseInput = haveCircuit ? JSON.parse(fs.readFileSync(INPUT, 'utf8')) : null;

function clone(o) {
  return JSON.parse(JSON.stringify(o));
}

/** Bump a decimal-string signal by one, keeping it a valid field element. */
function bump(value) {
  return String(BigInt(value) + 1n);
}

async function calcWitness(input) {
  const snarkjs = require('snarkjs');
  const out = path.join(os.tmpdir(), `wtns-${process.pid}-${Math.random().toString(36).slice(2)}.wtns`);
  try {
    await snarkjs.wtns.calculate(input, WASM, out);
    return out;
  } finally {
    // caller removes on success; on throw there is nothing to remove
  }
}

/** Assert that the circuit has no satisfying witness for `input`. */
async function assertRejects(input, label) {
  let threw = false;
  try {
    const out = await calcWitness(input);
    fs.rmSync(out, { force: true });
  } catch {
    threw = true;
  }
  assert.ok(threw, `circuit accepted a witness it must reject: ${label}`);
}

/**
 * Produce a proof out-of-process.
 *
 * snarkjs.groth16.fullProve loads the entire 635 MB proving key into the test
 * process and holds it there; on a 16 GB machine that thrashes and takes tens of
 * minutes. Shelling out keeps the memory in a child that exits, and lets us use
 * the native prover when it is available (~5 s instead of ~60 s).
 *
 * Set RAPIDSNARK=/path/to/prover to use the native prover.
 */
let cachedProof = null;
function proveOnce() {
  if (cachedProof) return cachedProof;
  const { execFileSync } = require('node:child_process');
  const wtns = path.join(ROOT, 'build', 'test-witness.wtns');
  const proofPath = path.join(ROOT, 'build', 'test-proof.json');
  const publicPath = path.join(ROOT, 'build', 'test-public.json');

  const cppWitness = path.join(ROOT, 'build', 'zkLogin_cpp', 'zkLogin');
  if (fs.existsSync(cppWitness)) {
    execFileSync(cppWitness, [INPUT, wtns], { cwd: ROOT });
  } else {
    execFileSync(
      process.execPath,
      [path.join(ROOT, 'build', 'zkLogin_js', 'generate_witness.js'),
       WASM, INPUT, wtns],
      { cwd: ROOT }
    );
  }

  const rapidsnark = process.env.RAPIDSNARK;
  if (rapidsnark && fs.existsSync(rapidsnark)) {
    execFileSync(rapidsnark, [ZKEY, wtns, proofPath, publicPath], { cwd: ROOT });
  } else {
    execFileSync(
      'npx',
      ['snarkjs', 'groth16', 'prove', ZKEY, wtns, proofPath, publicPath],
      { cwd: ROOT, env: { ...process.env, NODE_OPTIONS: '--max-old-space-size=8192' } }
    );
  }

  cachedProof = {
    proof: JSON.parse(fs.readFileSync(proofPath, 'utf8')),
    publicSignals: JSON.parse(fs.readFileSync(publicPath, 'utf8')),
  };
  return cachedProof;
}

test('completeness: honest JWT yields an accepted proof', { skip: !haveKeys && 'run npm run build && npm run setup' }, async () => {
  const snarkjs = require('snarkjs');
  const { proof, publicSignals } = proveOnce();
  const vkey = JSON.parse(fs.readFileSync(VKEY, 'utf8'));
  assert.strictEqual(await snarkjs.groth16.verify(vkey, publicSignals, proof), true);
  assert.strictEqual(publicSignals.length, 1, 'all_inputs_hash is the only public signal');
  assert.strictEqual(publicSignals[0], baseInput.all_inputs_hash);
});

// --- soundness ------------------------------------------------------------

const tamperings = [
  {
    label: 'forged RSA signature',
    why: 'RSAVerify65537 must reject a signature that is not the issuer\'s',
    mutate: (i) => { i.signature[0] = bump(i.signature[0]); },
  },
  {
    label: 'substituted RSA modulus',
    why: 'swapping in an attacker-controlled key must not verify',
    mutate: (i) => { i.modulus[0] = bump(i.modulus[0]); },
  },
  {
    label: 'nonce not bound to the ephemeral key',
    why: 'NonceChecker ties the JWT nonce to Poseidon(eph_pk, epoch, randomness)',
    mutate: (i) => { i.eph_public_key[0] = bump(i.eph_public_key[0]); },
  },
  {
    label: 'max_epoch altered after the JWT was issued',
    why: 'max_epoch is inside the nonce preimage, so it cannot be changed freely',
    mutate: (i) => { i.max_epoch = bump(i.max_epoch); },
  },
  {
    label: 'salt changed without updating all_inputs_hash',
    why: 'address_seed feeds all_inputs_hash; a different salt is a different address',
    mutate: (i) => { i.salt = bump(i.salt); },
  },
  {
    label: 'all_inputs_hash does not match the revealed signals',
    why: 'the single public input must commit to every revealed value',
    mutate: (i) => { i.all_inputs_hash = bump(i.all_inputs_hash); },
  },
  {
    label: 'claimed subject differs from the JWT body',
    why: 'ASCIISubstrExistsInB64 checks ext_kc really occurs in the base64 payload',
    mutate: (i) => { i.ext_kc[2] = String(Number(i.ext_kc[2]) ^ 1); },
  },
  {
    label: 'claimed audience differs from the JWT body',
    why: 'a proof for app A must not be replayable as a proof for app B',
    mutate: (i) => { i.ext_aud[2] = String(Number(i.ext_aud[2]) ^ 1); },
  },
  {
    label: 'corrupted SHA-2 padding',
    why: 'SHA2PadVerifier pins the message length so the hash cannot be re-framed',
    mutate: (i) => {
      const end = Number(i.num_sha2_blocks) * 64;
      i.padded_unsigned_jwt[end - 1] = bump(i.padded_unsigned_jwt[end - 1]);
    },
  },
  {
    label: 'JWT body byte flipped',
    why: 'any edit to the signed bytes must break the signature check',
    mutate: (i) => { i.padded_unsigned_jwt[120] = String(Number(i.padded_unsigned_jwt[120]) ^ 1); },
  },
];

for (const t of tamperings) {
  test(`soundness: rejects ${t.label}`, { skip: !haveCircuit && 'run npm run build' }, async () => {
    const input = clone(baseInput);
    t.mutate(input);
    assert.notDeepStrictEqual(input, baseInput, 'tampering must actually change the input');
    await assertRejects(input, `${t.label} -- ${t.why}`);
  });
}

test('soundness: a valid proof does not verify against a different statement', { skip: !haveKeys && 'run npm run build && npm run setup' }, async () => {
  const snarkjs = require('snarkjs');
  const { proof, publicSignals } = proveOnce();
  const vkey = JSON.parse(fs.readFileSync(VKEY, 'utf8'));
  const otherSignals = [bump(publicSignals[0])];
  assert.strictEqual(
    await snarkjs.groth16.verify(vkey, otherSignals, proof),
    false,
    'proof verified against public signals it was not generated for'
  );
});
