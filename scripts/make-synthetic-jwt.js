#!/usr/bin/env node
/**
 * Generate a synthetic, Google-shaped JWT and the matching circuit input.
 *
 * We deliberately do NOT ship a real Google token. The fixture inherited from
 * upstream mirrors is a genuine (expired) Google id_token belonging to a real
 * account, which we do not want to republish. A synthetic token signed by a
 * keypair we generate here is reproducible, safe to publish, and lets CI
 * regenerate inputs from scratch.
 *
 * Fidelity note: the claim structure, ordering and sizes mirror a real Google
 * id_token exactly (verified against the upstream fixture); only the signing key
 * differs. The circuit treats the modulus as a private input and reveals only a
 * hash of it, so nothing about the proving path depends on the key being
 * Google's.
 *
 *   node scripts/make-synthetic-jwt.js --out inputs/synthetic.json
 */

'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { buildPoseidon } = require('circomlibjs');

const enc = require('./jwt-encoder');
const { buildInput } = require('./build-input');

function parseArgs(argv) {
  const args = { out: 'inputs/synthetic.json', seed: 'eci-zk-final-project' };
  for (let i = 2; i < argv.length; i += 2) {
    const key = argv[i].replace(/^--/, '');
    args[key] = argv[i + 1];
  }
  return args;
}

/**
 * Deterministic RSA keys are not available from node's generateKeyPair, so we
 * generate a fresh one and persist it alongside the input. Reproducibility of
 * the *benchmark* does not require a fixed key -- the circuit cost is identical
 * for any 2048-bit modulus -- but the tests need key and token to agree.
 */
function generateKey() {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 65537,
  });
}

function modulusBuffer(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  return Buffer.from(jwk.n, 'base64url');
}

async function main() {
  const args = parseArgs(process.argv);
  const poseidon = await buildPoseidon();

  // --- user secrets ---------------------------------------------------------
  // Fixed values so the fixture is byte-stable across regenerations.
  const salt = 12345678901234567890123456789012345678n % (1n << 128n);
  const jwtRandomness = 29229108527107981601948220068988n;
  const ephPublicKey = [
    17932473587154777519561053972421347139n,
    134696963602902907403122104327765350261n,
  ];
  const maxEpoch = 190n;

  // --- nonce: the circuit recomputes this and compares against the JWT ------
  const nonceHash = enc.poseidonHash(
    [ephPublicKey[0], ephPublicKey[1], maxEpoch, jwtRandomness],
    poseidon
  );
  const nonce = enc.nonceFromHash(nonceHash);
  if (nonce.length !== 27) {
    throw new Error(`nonce must be 27 base64url chars, got ${nonce.length}`);
  }

  // --- JWT ------------------------------------------------------------------
  // Claim order and shape copied from a real Google id_token.
  const header = { alg: 'RS256', kid: 'synthetic-key-for-benchmarking-only', typ: 'JWT' };
  const aud = '560629365517-mt9j9arflcgi35i8hpoptr66qgo1lmfm.apps.googleusercontent.com';
  const iat = 1724725652;

  // --domain "@uba.ar" produces a Workspace-shaped token keyed on the verified
  // email, which is what the domain-bound circuit variant consumes. Google emits
  // email and email_verified for Workspace accounts when the `email` scope is
  // granted, so the claim set stays realistic.
  const domain = args.domain || null;
  const email = domain ? `${args.local || 'pedro.fuentes'}${domain}` : null;

  const payload = {
    iss: 'https://accounts.google.com',
    azp: aud,
    aud,
    sub: '111140461530246164526',
    ...(email ? { email, email_verified: true } : {}),
    nonce,
    nbf: iat - 300,
    iat,
    exp: iat + 3600,
    jti: 'f12fb4074a3b6bc9eebc6b33ee5718abd93ec72b',
  };

  const headerB64 = enc.b64urlEncode(Buffer.from(JSON.stringify(header)));
  const payloadB64 = enc.b64urlEncode(Buffer.from(JSON.stringify(payload)));
  const unsigned = `${headerB64}.${payloadB64}`;

  const { privateKey, publicKey } = generateKey();
  const signature = crypto.sign('sha256', Buffer.from(unsigned, 'ascii'), {
    key: privateKey,
    padding: crypto.constants.RSA_PKCS1_PADDING,
  });

  // Sanity: the token must verify with a standard library before we ask a
  // 1M-constraint circuit to agree.
  const ok = crypto.verify(
    'sha256',
    Buffer.from(unsigned, 'ascii'),
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
    signature
  );
  if (!ok) throw new Error('synthetic JWT failed local RSA verification');

  const input = await buildInput({
    headerB64,
    payloadB64,
    signature,
    modulus: modulusBuffer(publicKey),
    salt,
    ephPublicKey,
    maxEpoch,
    jwtRandomness,
    keyClaimName: domain ? 'email' : 'sub',
    domain,
    poseidon,
  });

  const outPath = path.resolve(__dirname, '..', args.out);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(input, null, 1) + '\n');

  // Persist the token and public key so tests can rebuild or tamper with it.
  const metaPath = outPath.replace(/\.json$/, '.meta.json');
  fs.writeFileSync(
    metaPath,
    JSON.stringify(
      {
        note:
          'Synthetic token for benchmarking. Not issued by Google, signs nothing real, ' +
          'and grants no access. The signing key is generated fresh on every run and is ' +
          'deliberately not recorded here — publishing a key labelled "private" trips ' +
          'secret scanners for no benefit, and re-running this script regenerates everything.',
        jwt: `${unsigned}.${enc.b64urlEncode(signature)}`,
        header,
        payload,
        publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
      },
      null,
      2
    ) + '\n'
  );

  console.log(`wrote ${path.relative(process.cwd(), outPath)}`);
  console.log(`wrote ${path.relative(process.cwd(), metaPath)}`);
  console.log(`  nonce            ${nonce}`);
  console.log(`  payload bytes    ${enc.b64urlDecode(payloadB64).length}`);
  console.log(`  sha2 blocks      ${input.num_sha2_blocks}`);
  if (domain) console.log(`  email / domain   ${email}  ->  ${domain}`);
  console.log(`  all_inputs_hash  ${input.all_inputs_hash}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
