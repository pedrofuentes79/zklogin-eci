/**
 * Encoder from a JWT into the ~40 signals the zkLogin circuit expects.
 *
 * Mysten's `jwtutils.ts` was never published outside the (now-deleted)
 * zklogin-circuits repository, and the surviving circuit mirrors ship only
 * hard-coded fixtures, so the rules below were derived from the circuit source
 * and verified against a known-good fixture by `test/encoder-groundtruth.test.js`.
 *
 * A published encoder does exist, in kzero-xyz/kzero-service
 * (packages/common/src/convert.ts, GPL-3.0), which we found only after writing
 * this one. We claim no originality for the mapping itself; this implementation
 * is independent and independently validated. Its `issMod4` derivation agrees
 * with ours, which is free corroboration of the alignment rule below.
 *
 * The base64 alignment rule is the subtle part. The circuit never decodes the
 * whole payload; for each claim it slices a base64 window out of the raw JWT and
 * compares the decoded bits against a claimed ASCII string. Because 3 bytes map
 * to 4 base64 characters, a claim starting at decoded byte offset `o` begins at
 * bit offset 2*(o mod 3) inside the window that starts at base64 character
 * 4*floor(o/3) + (o mod 3). See ASCIISubstrExistsInB64 in helpers/strings.circom,
 * which permits bit offsets 0, 2 and 4 only.
 */

'use strict';

const crypto = require('crypto');

const SHA256_BLOCK = 64;

// ---------------------------------------------------------------------------
// base64url helpers
// ---------------------------------------------------------------------------

function b64urlEncode(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

// ---------------------------------------------------------------------------
// Claim location
// ---------------------------------------------------------------------------

/**
 * Locate the "extended claim" for `name` inside the decoded payload.
 *
 * An extended claim is `"name":value` plus the single delimiter that follows it
 * (`,` or the closing `}`). It deliberately does NOT include a leading comma.
 * Verified against the fixture: for `sub`, ext_claim_length is 30 =
 * len('"sub"') + len(':') + len('"111140461530246164526"') + len(',').
 */
function findExtendedClaim(payload, name) {
  const key = `"${name}"`;
  const keyIndex = payload.indexOf(key);
  if (keyIndex === -1) throw new Error(`claim ${name} not found in payload`);

  let i = keyIndex + key.length;
  while (i < payload.length && /\s/.test(payload[i])) i++;
  if (payload[i] !== ':') throw new Error(`no colon after claim ${name}`);
  const colonIndex = i - keyIndex;
  i++;
  while (i < payload.length && /\s/.test(payload[i])) i++;

  const valueStart = i;
  if (payload[i] === '"') {
    i++;
    while (i < payload.length && payload[i] !== '"') {
      if (payload[i] === '\\') i++;
      i++;
    }
    i++; // closing quote
  } else {
    while (i < payload.length && !/[,}\s]/.test(payload[i])) i++;
  }
  const valueEnd = i;

  while (i < payload.length && /\s/.test(payload[i])) i++;
  if (payload[i] !== ',' && payload[i] !== '}') {
    throw new Error(`claim ${name} not terminated by ',' or '}'`);
  }
  const endIndex = i + 1; // include the delimiter

  return {
    ext: payload.slice(keyIndex, endIndex),
    offset: keyIndex,
    nameLength: key.length,
    colonIndex,
    valueIndex: valueStart - keyIndex,
    valueLength: valueEnd - valueStart,
  };
}

/**
 * Map a decoded-payload byte offset to the base64 window the circuit slices.
 * Returns the absolute index into padded_unsigned_jwt and the window length.
 */
function b64Window(payloadStartIndex, offset, extLength) {
  const g = Math.floor(offset / 3);
  const r = offset % 3;
  return {
    indexB64: payloadStartIndex + 4 * g + r,
    lengthB64: Math.ceil((2 * r + 8 * extLength) / 6),
  };
}

function asciiPad(str, len) {
  if (str.length > len) {
    throw new Error(`value of length ${str.length} exceeds circuit maximum ${len}`);
  }
  const out = new Array(len).fill('0');
  for (let i = 0; i < str.length; i++) out[i] = String(str.charCodeAt(i));
  return out;
}

// ---------------------------------------------------------------------------
// Big-integer limb packing (RSA signature / modulus)
// ---------------------------------------------------------------------------

/** Split a 2048-bit big-endian buffer into 32 little-endian 64-bit limbs. */
function toLimbs(buf, nLimbs = 32, limbBits = 64n) {
  let v = BigInt('0x' + buf.toString('hex'));
  const mask = (1n << limbBits) - 1n;
  const limbs = [];
  for (let i = 0; i < nLimbs; i++) {
    limbs.push((v & mask).toString());
    v >>= limbBits;
  }
  if (v !== 0n) throw new Error('value does not fit in the requested limbs');
  return limbs;
}

// ---------------------------------------------------------------------------
// SHA-256 padding, replicated so the circuit's SHA2PadVerifier is satisfied
// ---------------------------------------------------------------------------

function shaPad(unsignedJwt, maxLen) {
  const msg = Buffer.from(unsignedJwt, 'ascii');
  const bitLen = BigInt(msg.length) * 8n;
  // 1 byte for 0x80, 8 bytes for the length field.
  const nBlocks = Math.ceil((msg.length + 1 + 8) / SHA256_BLOCK);
  const paddedLen = nBlocks * SHA256_BLOCK;
  if (paddedLen > maxLen) {
    throw new Error(
      `JWT needs ${paddedLen} bytes (${nBlocks} SHA-2 blocks) but circuit allows ${maxLen}`
    );
  }
  const out = Buffer.alloc(maxLen, 0);
  msg.copy(out, 0);
  out[msg.length] = 0x80;
  out.writeBigUInt64BE(bitLen, paddedLen - 8);
  return { bytes: out, numBlocks: nBlocks };
}

// ---------------------------------------------------------------------------
// Nonce
// ---------------------------------------------------------------------------

/**
 * The circuit checks the low `nonceBitLen` (160) bits of Poseidon(ephPk0, ephPk1,
 * maxEpoch, randomness), big-endian, against the base64url-decoded nonce string.
 * See NonceChecker in helpers/jwtchecks.circom.
 */
function nonceFromHash(hashBigInt, nonceBitLen = 160) {
  const masked = hashBigInt & ((1n << BigInt(nonceBitLen)) - 1n);
  const bytes = Buffer.from(masked.toString(16).padStart(nonceBitLen / 4, '0'), 'hex');
  return b64urlEncode(bytes);
}

// ---------------------------------------------------------------------------
// HashBytesToField, replicated from helpers/hasher.circom
// ---------------------------------------------------------------------------

/**
 * Pack `bytes` into 248-bit (31-byte) big-endian words and Poseidon-hash them.
 * Chunks are aligned from the END of the array (the circuit reverses to
 * little-endian, chunks, then reverses back), so the final chunk is the short one.
 */
function hashBytesToField(bytes, poseidon) {
  const SEG = 31;
  const outCount = Math.ceil(bytes.length / SEG) || 1;
  const reversed = [...bytes].reverse();
  const packed = [];
  for (let i = 0; i < outCount; i++) {
    const seg = reversed.slice(i * SEG, (i + 1) * SEG);
    let v = 0n;
    // Segments2NumLE: element j contributes at 2^(8j) within the word.
    for (let j = 0; j < seg.length; j++) v += BigInt(seg[j]) << BigInt(8 * j);
    packed.push(v);
  }
  packed.reverse();
  return poseidonHash(packed, poseidon);
}

/** Hasher(n) from helpers/hasher.circom: Poseidon for n<=16, split-and-combine to 32. */
function poseidonHash(inputs, poseidon) {
  const F = poseidon.F;
  const toBig = (x) => F.toObject(x);
  if (inputs.length <= 16) {
    return toBig(poseidon(inputs));
  }
  if (inputs.length <= 32) {
    const a = poseidon(inputs.slice(0, 16));
    const b = poseidon(inputs.slice(16));
    return toBig(poseidon([F.toObject(a), F.toObject(b)]));
  }
  throw new Error('Hasher supports at most 32 inputs');
}

module.exports = {
  b64urlEncode,
  b64urlDecode,
  findExtendedClaim,
  b64Window,
  asciiPad,
  toLimbs,
  shaPad,
  nonceFromHash,
  hashBytesToField,
  poseidonHash,
  SHA256_BLOCK,
};
