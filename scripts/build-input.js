/**
 * Build the full zkLogin circuit input from a JWT and the user's secrets.
 *
 * All derivations are cross-checked against a known-good fixture by
 * test/encoder-groundtruth.test.js. See scripts/jwt-encoder.js for the
 * base64-alignment rule, which is the non-obvious part.
 */

'use strict';

const { buildPoseidon } = require('circomlibjs');
const enc = require('./jwt-encoder');

/** The production instantiation: zkLogin(248, 64*25, 32, 115, 126, 145, 6, 165). */
const PRODUCTION_PARAMS = {
  maxHeaderLen: 248,
  maxPaddedUnsignedJWTLen: 64 * 25,
  maxKCNameLen: 32,
  maxKCValueLen: 115,
  maxExtKCLen: 126,
  maxAudValueLen: 145,
  maxWhiteSpaceLen: 6,
  maxExtIssLength: 165,
};

/** Sizes the circuit derives internally from the construction parameters. */
function derivedSizes(p) {
  const nonceNameLength = 7; // '"nonce"'
  const nonceValueLength = 29; // 27 base64 chars + 2 quotes
  const audNameLength = 5; // '"aud"'
  const maxEVNameLenWithQuotes = 16;
  const maxEVValueLen = 29;
  return {
    nonceNameLength,
    nonceValueLength,
    maxExtNonceLength: nonceNameLength + nonceValueLength + 2 + p.maxWhiteSpaceLen,
    maxEVNameLenWithQuotes,
    maxEVValueLen,
    maxExtEVLength: maxEVNameLenWithQuotes + maxEVValueLen + 2 + p.maxWhiteSpaceLen,
    audNameLength,
    maxAudValueLenWithQuotes: p.maxAudValueLen + 2,
    maxExtAudLength: audNameLength + (p.maxAudValueLen + 2) + 2 + p.maxWhiteSpaceLen,
    maxExtIssLengthB64: 4 * (1 + Math.floor(p.maxExtIssLength / 3)),
  };
}

/** Strip surrounding quotes if present, then zero-pad to `len`. */
function unquotePad(value, len) {
  const inner = value.startsWith('"') && value.endsWith('"') ? value.slice(1, -1) : value;
  return enc.asciiPad(inner, len);
}

async function buildInput(opts) {
  const p = { ...PRODUCTION_PARAMS, ...(opts.params || {}) };
  const d = derivedSizes(p);
  const poseidon = opts.poseidon || (await buildPoseidon());

  const { headerB64, payloadB64 } = opts;
  const unsignedJwt = `${headerB64}.${payloadB64}`;
  const payload = enc.b64urlDecode(payloadB64).toString('ascii');

  const payloadStartIndex = headerB64.length + 1;
  const { bytes: paddedBytes, numBlocks } = enc.shaPad(unsignedJwt, p.maxPaddedUnsignedJWTLen);

  const keyClaimName = opts.keyClaimName || 'sub';
  const kc = enc.findExtendedClaim(payload, keyClaimName);
  const aud = enc.findExtendedClaim(payload, 'aud');
  const nonce = enc.findExtendedClaim(payload, 'nonce');
  const iss = enc.findExtendedClaim(payload, 'iss');

  // When the key claim is not `email`, the circuit expects the nonce claim to be
  // supplied in the email_verified slot so the parser has well-formed input.
  // See section 6 of zkLoginMain.circom.
  const ev = keyClaimName === 'email' ? enc.findExtendedClaim(payload, 'email_verified') : nonce;

  const kcWin = enc.b64Window(payloadStartIndex, kc.offset, kc.ext.length);
  const audWin = enc.b64Window(payloadStartIndex, aud.offset, aud.ext.length);
  const nonceWin = enc.b64Window(payloadStartIndex, nonce.offset, nonce.ext.length);
  const evWin = enc.b64Window(payloadStartIndex, ev.offset, ev.ext.length);
  const issWin = enc.b64Window(payloadStartIndex, iss.offset, iss.ext.length);

  // --- field-element derivations (must mirror helpers/hasher.circom) ---------
  const H = (xs) => enc.poseidonHash(xs, poseidon);
  const HB = (bytes) => enc.hashBytesToField(bytes, poseidon);

  const nums = (arr) => arr.map((x) => Number(x));

  const headerBytes = nums(enc.asciiPad(headerB64, p.maxHeaderLen));
  const headerF = HB(headerBytes);

  const kcNameBytes = nums(unquotePad(kc.ext.slice(0, kc.nameLength), p.maxKCNameLen));
  const kcValueRaw = kc.ext.slice(kc.valueIndex, kc.valueIndex + kc.valueLength);
  const kcValueBytes = nums(unquotePad(kcValueRaw, p.maxKCValueLen));
  const audValueRaw = aud.ext.slice(aud.valueIndex, aud.valueIndex + aud.valueLength);
  const audValueBytes = nums(unquotePad(audValueRaw, p.maxAudValueLen));

  const kcNameF = HB(kcNameBytes);
  const kcValueF = HB(kcValueBytes);
  const audValueF = HB(audValueBytes);

  // iss is revealed as raw base64; the circuit slices it out of the JWT verbatim.
  const issB64Slice = [];
  for (let i = 0; i < d.maxExtIssLengthB64; i++) {
    issB64Slice.push(i < issWin.lengthB64 ? paddedBytes[issWin.indexB64 + i] : 0);
  }
  const issB64F = HB(issB64Slice);
  const issIndexInPayloadMod4 = (issWin.indexB64 - payloadStartIndex) % 4;

  const modulusLimbs = enc.toLimbs(opts.modulus);
  const signatureLimbs = enc.toLimbs(opts.signature);
  // HashToField(64, 32) over the big-endian limb order.
  const modulusBE = [...modulusLimbs].reverse().map((x) => BigInt(x));
  const modulusF = packLimbsToField(modulusBE, poseidon);

  const salt = BigInt(opts.salt);
  const hashedSalt = H([salt]);
  const addressSeed = H([kcNameF, kcValueF, audValueF, hashedSalt]);

  const ephPk = opts.ephPublicKey.map((x) => BigInt(x));
  const maxEpoch = BigInt(opts.maxEpoch);
  const jwtRandomness = BigInt(opts.jwtRandomness);

  // Domain-bound variant: the circuit hashes domain_F into all_inputs_hash, so
  // the domain is covered by the public input rather than merely asserted.
  const maxDomainLen = opts.maxDomainLen || 32;
  let domainSignals = null;
  if (opts.domain) {
    // '@' claims the exact domain; '.' claims any subdomain of it. See
    // DomainSuffixChecker in circuits-ext/domain.circom.
    if (!opts.domain.startsWith('@') && !opts.domain.startsWith('.')) {
      throw new Error(`domain must start with '@' (exact) or '.' (subtree): got ${opts.domain}`);
    }
    if (keyClaimName !== 'email') {
      throw new Error('domain binding requires keyClaimName="email"');
    }
    const emailValue = kcValueRaw.replace(/^"|"$/g, '');
    if (!emailValue.endsWith(opts.domain)) {
      throw new Error(`email ${emailValue} does not end with ${opts.domain}`);
    }
    const domainBytes = nums(enc.asciiPad(opts.domain, maxDomainLen));
    domainSignals = {
      domain: domainBytes.map(String),
      domain_length: String(opts.domain.length),
      domainF: HB(domainBytes),
    };
  }

  const hashPreimage = [
    ephPk[0],
    ephPk[1],
    addressSeed,
    maxEpoch,
    issB64F,
    BigInt(issIndexInPayloadMod4),
    headerF,
    modulusF,
  ];
  if (domainSignals) hashPreimage.push(domainSignals.domainF);
  const allInputsHash = H(hashPreimage);

  const S = (x) => String(x);
  return {
    padded_unsigned_jwt: [...paddedBytes].map(S),
    payload_start_index: S(payloadStartIndex),
    num_sha2_blocks: S(numBlocks),
    payload_len: S(payloadB64.length),

    signature: signatureLimbs,
    modulus: modulusLimbs,

    ext_kc: enc.asciiPad(kc.ext, p.maxExtKCLen),
    ext_kc_length: S(kc.ext.length),
    kc_index_b64: S(kcWin.indexB64),
    kc_length_b64: S(kcWin.lengthB64),
    kc_name_length: S(kc.nameLength),
    kc_colon_index: S(kc.colonIndex),
    kc_value_index: S(kc.valueIndex),
    kc_value_length: S(kc.valueLength),

    ext_nonce: enc.asciiPad(nonce.ext, d.maxExtNonceLength),
    ext_nonce_length: S(nonce.ext.length),
    nonce_index_b64: S(nonceWin.indexB64),
    nonce_length_b64: S(nonceWin.lengthB64),
    nonce_colon_index: S(nonce.colonIndex),
    nonce_value_index: S(nonce.valueIndex),

    eph_public_key: ephPk.map(S),
    max_epoch: S(maxEpoch),
    jwt_randomness: S(jwtRandomness),

    ext_ev: enc.asciiPad(ev.ext, d.maxExtEVLength),
    ext_ev_length: S(ev.ext.length),
    ev_index_b64: S(evWin.indexB64),
    ev_length_b64: S(evWin.lengthB64),
    ev_name_length: S(ev.nameLength),
    ev_colon_index: S(ev.colonIndex),
    ev_value_index: S(ev.valueIndex),
    ev_value_length: S(ev.valueLength),

    ext_aud: enc.asciiPad(aud.ext, d.maxExtAudLength),
    ext_aud_length: S(aud.ext.length),
    aud_index_b64: S(audWin.indexB64),
    aud_length_b64: S(audWin.lengthB64),
    aud_colon_index: S(aud.colonIndex),
    aud_value_index: S(aud.valueIndex),
    aud_value_length: S(aud.valueLength),

    iss_index_b64: S(issWin.indexB64),
    iss_length_b64: S(issWin.lengthB64),

    salt: S(salt),
    ...(domainSignals
      ? { domain: domainSignals.domain, domain_length: domainSignals.domain_length }
      : {}),
    all_inputs_hash: S(allInputsHash),
  };
}

/**
 * HashToField(64, 32): reinterpret 32 big-endian 64-bit limbs as one 2048-bit
 * big-endian integer, split into 248-bit chunks aligned from the right, hash.
 */
function packLimbsToField(limbsBE, poseidon) {
  let v = 0n;
  for (const limb of limbsBE) v = (v << 64n) | limb;
  const totalBits = 64 * limbsBE.length;
  const packWidth = 248;
  const outCount = Math.ceil(totalBits / packWidth);
  const chunks = [];
  const mask = (1n << BigInt(packWidth)) - 1n;
  let rest = v;
  for (let i = 0; i < outCount; i++) {
    chunks.push(rest & mask);
    rest >>= BigInt(packWidth);
  }
  chunks.reverse();
  return enc.poseidonHash(chunks, poseidon);
}

module.exports = { buildInput, PRODUCTION_PARAMS, derivedSizes, packLimbsToField };
