#!/usr/bin/env node
/**
 * Drive a real Google sign-in and turn the resulting id_token into a circuit input.
 *
 * The synthetic generator signs tokens with our own key, which is right for
 * benchmarking and CI but proves nothing about whether the circuit handles what
 * Google actually emits. This script closes that gap end to end.
 *
 * The circuit checks that the JWT's `nonce` equals
 * Poseidon(eph_pk[0], eph_pk[1], max_epoch, jwt_randomness), so the ephemeral key
 * has to be chosen *before* signing in and the derived nonce handed to Google, so
 * that Google's signature covers it. That is why this cannot be done with a token
 * you happen to have lying around.
 *
 *   node scripts/real-jwt.js login \
 *        --client-id <ID> --client-secret <SECRET> --domain .example.org
 *
 * Uses the authorization code flow with PKCE. Google disabled the implicit flow
 * (`response_type=id_token`) for clients created after ~2024 — it now answers
 * `Error 400: unsupported_response_type` — so the code flow is the only option.
 *
 * PRIVACY. The token identifies you: it carries your email, your Google subject
 * id, and is a bearer credential until it expires (~1 hour). Everything written
 * goes to real-jwt/, which is gitignored. Do not commit it.
 */

'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { buildPoseidon } = require('circomlibjs');

const enc = require('./jwt-encoder');
const { buildInput } = require('./build-input');

const ROOT = path.resolve(__dirname, '..');
const OUT_DIR = path.join(ROOT, 'real-jwt');

function parseArgs(argv) {
  const args = { _: argv[2] };
  for (let i = 3; i < argv.length; i += 2) args[argv[i].replace(/^--/, '')] = argv[i + 1];
  return args;
}

const randomFieldBits = (bits) =>
  BigInt('0x' + crypto.randomBytes(bits / 8).toString('hex'));

function usage(msg) {
  console.error(`
${msg}

You need a Google OAuth 2.0 Client ID and Secret (free, a couple of minutes):
  1. https://console.cloud.google.com/apis/credentials
  2. Create Credentials -> OAuth client ID -> Web application
  3. Authorized redirect URI:  http://localhost:8080
  4. Copy both the Client ID and the Client secret

  node scripts/real-jwt.js login \
       --client-id <ID> --client-secret <SECRET> --domain <DOMAIN>

--domain is required and takes an anchored suffix: "@example.org" proves that
exact domain, ".example.org" proves membership of any subdomain of it. Add
--port N if 8080 is taken (the matching redirect URI must be registered too).
`);
  process.exit(2);
}

/** Serve one request on `port`, resolving with the OAuth query parameters. */
function awaitRedirect(port) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url, `http://localhost:${port}`);
      if (url.pathname !== '/') {
        res.writeHead(404).end();
        return;
      }
      const error = url.searchParams.get('error');
      const code = url.searchParams.get('code');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        `<!doctype html><meta charset="utf-8"><title>zkLogin</title>` +
          `<body style="font:16px system-ui;padding:3rem;max-width:34rem">` +
          (code
            ? `<h1>Signed in</h1><p>You can close this tab and return to the terminal.</p>`
            : `<h1>Sign-in failed</h1><pre>${error || 'no code returned'}</pre>`) +
          `</body>`
      );
      server.close();
      if (code) resolve(code);
      else reject(new Error(`Google returned: ${error || 'no authorization code'}`));
    });
    server.on('error', (err) =>
      reject(
        err.code === 'EADDRINUSE'
          ? new Error(`port ${port} is already in use — pass --port with a free port`)
          : err
      )
    );
    server.listen(port);
  });
}

async function exchangeCode({ code, clientId, clientSecret, redirectUri, verifier }) {
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: clientId,
      client_secret: clientSecret,
      redirect_uri: redirectUri,
      grant_type: 'authorization_code',
      code_verifier: verifier,
    }),
  });
  const body = await res.json();
  if (!res.ok) {
    throw new Error(
      `token exchange failed (HTTP ${res.status}): ${body.error} — ${body.error_description || ''}`
    );
  }
  if (!body.id_token) throw new Error('token response contained no id_token');
  return body.id_token;
}

async function fetchGoogleModulus(kid) {
  const res = await fetch('https://www.googleapis.com/oauth2/v3/certs');
  if (!res.ok) throw new Error(`fetching Google JWKs failed: HTTP ${res.status}`);
  const { keys } = await res.json();
  const jwk = keys.find((k) => k.kid === kid);
  if (!jwk) throw new Error(`Google has no published key with kid=${kid} (keys rotate every few days)`);
  return Buffer.from(jwk.n, 'base64url');
}

/** Turn an id_token plus session secrets into a circuit input. */
async function inputFromToken(token, session, domain) {
  const [headerB64, payloadB64, signatureB64] = token.trim().split('.');
  if (!signatureB64) throw new Error('that does not look like a JWT (expected three parts)');
  const header = JSON.parse(enc.b64urlDecode(headerB64).toString());
  const payload = JSON.parse(enc.b64urlDecode(payloadB64).toString());

  // Fail specifically here rather than opaquely inside a 1M-constraint circuit.
  const problems = [];
  if (header.alg !== 'RS256') problems.push(`alg is ${header.alg}; the circuit needs RS256`);
  if (payload.nonce !== session.nonce) {
    problems.push(`nonce mismatch: token has ${payload.nonce}, expected ${session.nonce}`);
  }
  if (!payload.email) problems.push('no email claim (was the "email" scope granted?)');
  if (payload.email_verified !== true) {
    problems.push(`email_verified is ${payload.email_verified}; the circuit requires true`);
  }
  if (payload.email && !payload.email.endsWith(domain)) {
    problems.push(
      `email ${payload.email} does not end with ${domain}` +
        (payload.hd ? ` (hosted domain is ${payload.hd})` : ' (not a Workspace account)')
    );
  }
  if (problems.length) throw new Error('cannot use this token:\n  - ' + problems.join('\n  - '));

  const input = await buildInput({
    headerB64,
    payloadB64,
    signature: enc.b64urlDecode(signatureB64),
    modulus: await fetchGoogleModulus(header.kid),
    salt: BigInt(session.salt),
    ephPublicKey: session.ephPublicKey.map(BigInt),
    maxEpoch: BigInt(session.maxEpoch),
    jwtRandomness: BigInt(session.jwtRandomness),
    keyClaimName: 'email',
    domain,
  });
  return { input, header, payload };
}

async function login(args) {
  if (!args['client-id']) usage('Missing --client-id.');
  if (!args['client-secret']) usage('Missing --client-secret.');

  // Deliberately no default. The domain is the entire claim being made, so
  // silently picking one would let someone build a proof asserting an
  // affiliation they never asked for.
  if (!args.domain) usage('Missing --domain.');
  const domain = args.domain;
  const port = Number(args.port || 8080);
  const redirectUri = `http://localhost:${port}`;
  const poseidon = await buildPoseidon();

  // The ephemeral key is only hashed by the circuit, so any two field elements
  // work here. A real wallet would use its Ed25519 key split into 128-bit halves.
  const session = {
    ephPublicKey: [randomFieldBits(128), randomFieldBits(128)],
    jwtRandomness: randomFieldBits(128),
    maxEpoch: 190n,
    salt: randomFieldBits(128),
  };
  session.nonce = enc.nonceFromHash(
    enc.poseidonHash(
      [session.ephPublicKey[0], session.ephPublicKey[1], session.maxEpoch, session.jwtRandomness],
      poseidon
    )
  );

  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');

  const url =
    'https://accounts.google.com/o/oauth2/v2/auth?' +
    new URLSearchParams({
      client_id: args['client-id'],
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: 'openid email',
      nonce: session.nonce,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      prompt: 'consent select_account',
    }).toString();

  console.log(`
Open this URL and sign in with the account you want to prove:

${url}

Waiting for the redirect on ${redirectUri} …  (Ctrl-C to abort)
Nonce bound into this sign-in: ${session.nonce}
`);

  const code = await awaitRedirect(port);
  console.log('Got the authorization code, exchanging it for an id_token…');
  const token = await exchangeCode({
    code,
    clientId: args['client-id'],
    clientSecret: args['client-secret'],
    redirectUri,
    verifier,
  });

  const { input, header, payload } = await inputFromToken(token, session, domain);

  fs.mkdirSync(OUT_DIR, { recursive: true });
  const outPath = path.join(OUT_DIR, 'input.json');
  fs.writeFileSync(outPath, JSON.stringify(input, null, 1) + '\n');
  fs.writeFileSync(path.join(OUT_DIR, 'token.jwt'), token + '\n');

  console.log(`
Built a circuit input from a genuine Google token.

  issuer          ${payload.iss}
  email           ${payload.email}   (verified: ${payload.email_verified})
  hosted domain   ${payload.hd || '(not a Workspace account)'}
  claimed domain  ${domain}
  key id          ${header.kid}
  sha2 blocks     ${input.num_sha2_blocks}

  wrote ${path.relative(ROOT, outPath)}   (gitignored — identifies you)

Next:
  node build/ext/zkLoginDomain_js/generate_witness.js \\
       build/ext/zkLoginDomain_js/zkLoginDomain.wasm \\
       real-jwt/input.json real-jwt/witness.wtns
`);
}

const args = parseArgs(process.argv);
if (args._ !== 'login') usage('usage: real-jwt.js login [options]');
login(args).catch((err) => {
  console.error('\n' + err.message);
  process.exit(1);
});
