/**
 * Soundness tests for the domain-bound extension.
 *
 * The extension adds one capability -- "my provider-verified email is at domain
 * D" -- and with it a specific set of ways to lie. Each test below is one of
 * them. The most important is `binding`: if domain_F were not folded into
 * all_inputs_hash, every other check here would still pass and the whole claim
 * would still be worthless, because a verifier would have no way to tell which
 * domain a proof was made for.
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const { buildPoseidon } = require('circomlibjs');
const enc = require('../scripts/jwt-encoder');
const { buildInput } = require('../scripts/build-input');

const ROOT = path.resolve(__dirname, '..');
const WASM = path.join(ROOT, 'build', 'ext', 'zkLoginDomain_js', 'zkLoginDomain.wasm');
const haveCircuit = fs.existsSync(WASM);

const EPH = [17932473587154777519561053972421347139n, 134696963602902907403122104327765350261n];
const MAX_EPOCH = 190n;
const RANDOMNESS = 29229108527107981601948220068988n;
const SALT = 12345678901234567890123456789012345678n % (1n << 128n);
const AUD = '560629365517-mt9j9arflcgi35i8hpoptr66qgo1lmfm.apps.googleusercontent.com';

let poseidon;
let key;

test.before(async () => {
  poseidon = await buildPoseidon();
  key = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 65537 });
});

/** Mint a Workspace-shaped Google token for `email` and encode it for the circuit. */
async function mint({ email, domain, emailVerified = true }) {
  const nonceHash = enc.poseidonHash([EPH[0], EPH[1], MAX_EPOCH, RANDOMNESS], poseidon);
  const nonce = enc.nonceFromHash(nonceHash);
  const iat = 1724725652;
  const payload = {
    iss: 'https://accounts.google.com',
    azp: AUD,
    aud: AUD,
    sub: '111140461530246164526',
    email,
    email_verified: emailVerified,
    nonce,
    nbf: iat - 300,
    iat,
    exp: iat + 3600,
    jti: 'f12fb4074a3b6bc9eebc6b33ee5718abd93ec72b',
  };
  const headerB64 = enc.b64urlEncode(
    Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'test', typ: 'JWT' }))
  );
  const payloadB64 = enc.b64urlEncode(Buffer.from(JSON.stringify(payload)));
  const signature = crypto.sign('sha256', Buffer.from(`${headerB64}.${payloadB64}`, 'ascii'), {
    key: key.privateKey,
    padding: crypto.constants.RSA_PKCS1_PADDING,
  });
  return buildInput({
    headerB64,
    payloadB64,
    signature,
    modulus: Buffer.from(key.publicKey.export({ format: 'jwk' }).n, 'base64url'),
    salt: SALT,
    ephPublicKey: EPH,
    maxEpoch: MAX_EPOCH,
    jwtRandomness: RANDOMNESS,
    keyClaimName: 'email',
    domain,
    poseidon,
  });
}

async function witnessSucceeds(input) {
  const snarkjs = require('snarkjs');
  const out = path.join(os.tmpdir(), `dom-${process.pid}-${Math.random().toString(36).slice(2)}.wtns`);
  try {
    await snarkjs.wtns.calculate(input, WASM, out);
    fs.rmSync(out, { force: true });
    return true;
  } catch {
    return false;
  }
}

const skip = !haveCircuit && 'run: circom circuits-ext/zkLoginDomain.circom --r1cs --wasm -o build/ext -l node_modules';

// --- completeness ---------------------------------------------------------

test('completeness: an @uba.ar account proves the @uba.ar domain', { skip }, async () => {
  const input = await mint({ email: 'pedro.fuentes@uba.ar', domain: '@uba.ar' });
  assert.ok(await witnessSucceeds(input), 'honest domain claim was rejected');
});

// --- the binding property -------------------------------------------------

test('binding: the asserted domain changes the public input', { skip }, async () => {
  // all_inputs_hash is the circuit's only public signal. If the domain were not
  // in its preimage, these two statements would be indistinguishable to a
  // verifier and a @gmail.com proof would pass as a @uba.ar one.
  const uba = await mint({ email: 'pedro.fuentes@uba.ar', domain: '@uba.ar' });
  const gmail = await mint({ email: 'pedro.fuentes@gmail.com', domain: '@gmail.com' });
  assert.notStrictEqual(
    uba.all_inputs_hash,
    gmail.all_inputs_hash,
    'domain is not covered by the public input — the claim would be unauthenticated'
  );
});

test('binding: swapping the domain without re-deriving the hash is rejected', { skip }, async () => {
  const input = await mint({ email: 'pedro.fuentes@uba.ar', domain: '@uba.ar' });
  const forged = JSON.parse(JSON.stringify(input));
  const other = enc.asciiPad('@gmail.com', 32);
  forged.domain = other;
  forged.domain_length = '10';
  assert.ok(!(await witnessSucceeds(forged)), 'accepted a domain the hash does not commit to');
});

// --- suffix-matching attacks ---------------------------------------------

test('rejects a domain the email does not end with', { skip }, async () => {
  const input = await mint({ email: 'pedro.fuentes@gmail.com', domain: '@gmail.com' });
  const forged = JSON.parse(JSON.stringify(input));
  forged.domain = enc.asciiPad('@uba.ar', 32);
  forged.domain_length = '7';
  assert.ok(!(await witnessSucceeds(forged)), 'a gmail account claimed uba.ar');
});

test("rejects the look-alike suffix attack (evil-uba.ar)", { skip }, async () => {
  // Without the leading '@', "uba.ar" is a suffix of "attacker@evil-uba.ar".
  // The anchor is what stops an attacker registering a confusable domain.
  const input = await mint({ email: 'attacker@evil-uba.ar', domain: '@evil-uba.ar' });
  assert.ok(await witnessSucceeds(input), 'sanity: the real domain should verify');

  const forged = JSON.parse(JSON.stringify(input));
  forged.domain = enc.asciiPad('@uba.ar', 32);
  forged.domain_length = '7';
  assert.ok(!(await witnessSucceeds(forged)), 'evil-uba.ar passed as uba.ar');
});

test('rejects a domain missing the @ anchor', { skip }, async () => {
  const input = await mint({ email: 'attacker@evil-uba.ar', domain: '@evil-uba.ar' });
  const forged = JSON.parse(JSON.stringify(input));
  forged.domain = enc.asciiPad('uba.ar', 32); // no '@'
  forged.domain_length = '6';
  assert.ok(!(await witnessSucceeds(forged)), 'unanchored suffix accepted');
});

test('rejects a domain claiming to be the entire email', { skip }, async () => {
  // There must be a local part; "@uba.ar" alone is not an account at uba.ar.
  const input = await mint({ email: 'pedro.fuentes@uba.ar', domain: '@uba.ar' });
  const forged = JSON.parse(JSON.stringify(input));
  forged.domain_length = String(Number(forged.kc_value_length) - 2);
  assert.ok(!(await witnessSucceeds(forged)), 'domain consumed the whole email');
});

test('rejects an inconsistent domain_length', { skip }, async () => {
  const input = await mint({ email: 'pedro.fuentes@uba.ar', domain: '@uba.ar' });
  const forged = JSON.parse(JSON.stringify(input));
  forged.domain_length = '4'; // claim only "@uba" of "@uba.ar"
  assert.ok(!(await witnessSucceeds(forged)), 'truncated domain length accepted');
});

// --- subtree anchor ('.') -------------------------------------------------

test('subtree: @dc.uba.ar proves .uba.ar', { skip }, async () => {
  const input = await mint({ email: 'pedro.fuentes@dc.uba.ar', domain: '.uba.ar' });
  assert.ok(await witnessSucceeds(input), 'subdomain could not prove its parent');
});

test('subtree: arbitrary depth proves .uba.ar', { skip }, async () => {
  const input = await mint({ email: 'pedro@a.b.dc.uba.ar', domain: '.uba.ar' });
  assert.ok(await witnessSucceeds(input), 'nested subdomain rejected');
});

test('subtree: evil-uba.ar cannot prove .uba.ar', { skip }, async () => {
  // The whole point of requiring an anchor. A hyphen is not a label boundary,
  // so a confusable registration must not satisfy a claim about uba.ar.
  const input = await mint({ email: 'attacker@evil-uba.ar', domain: '@evil-uba.ar' });
  const forged = JSON.parse(JSON.stringify(input));
  forged.domain = enc.asciiPad('.uba.ar', 32);
  forged.domain_length = '7';
  assert.ok(!(await witnessSucceeds(forged)), 'evil-uba.ar satisfied .uba.ar');
});

test('subtree: the apex does not satisfy the subtree form', { skip }, async () => {
  // pedro@uba.ar ends with "@uba.ar", not ".uba.ar". The two anchors describe
  // different sets and neither subsumes the other, so the revealed domain says
  // exactly which was proven.
  const input = await mint({ email: 'pedro.fuentes@uba.ar', domain: '@uba.ar' });
  const forged = JSON.parse(JSON.stringify(input));
  forged.domain = enc.asciiPad('.uba.ar', 32);
  forged.domain_length = '7';
  assert.ok(!(await witnessSucceeds(forged)), 'apex address satisfied the subtree form');
});

test('subtree: a letter is not a valid anchor', { skip }, async () => {
  const input = await mint({ email: 'pedro@dc.uba.ar', domain: '.uba.ar' });
  const forged = JSON.parse(JSON.stringify(input));
  forged.domain = enc.asciiPad('cuba.ar', 32); // suffix of "dc.uba.ar"? no — but unanchored
  forged.domain_length = '7';
  assert.ok(!(await witnessSucceeds(forged)), 'unanchored domain accepted');
});

// --- provider guarantees --------------------------------------------------

test('encoder refuses a domain the email does not end with', async () => {
  await assert.rejects(
    () => mint({ email: 'pedro@gmail.com', domain: '@uba.ar' }),
    /does not end with/
  );
});

test('encoder refuses a domain with no anchor', async () => {
  await assert.rejects(() => mint({ email: 'pedro@uba.ar', domain: 'uba.ar' }), /must start with/);
});
