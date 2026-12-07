import crypto from 'node:crypto';

// Precompute GF(2^8) exponential and logarithm tables using primitive element 0x03
// and AES irreducible polynomial 0x11b (x^8 + x^4 + x^3 + x + 1).
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);

(function initGF256() {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    EXP[i + 255] = x;
    LOG[x] = i;
    const x2 = (x << 1) ^ (x & 0x80 ? 0x11b : 0);
    x = (x2 ^ x) & 0xff;
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function gfDiv(a, b) {
  if (b === 0) throw new Error('Division by zero in GF(256)');
  if (a === 0) return 0;
  return EXP[LOG[a] + 255 - LOG[b]];
}

/**
 * Splits a secret buffer into N shares requiring M shares to reconstruct.
 * Each returned share is (1 + secret.length) bytes: [x_coord (1..N), ...y_bytes].
 */
export function splitSecret(secretBuffer, m, n) {
  if (!Buffer.isBuffer(secretBuffer) && !(secretBuffer instanceof Uint8Array)) {
    throw new TypeError('Secret must be a Buffer or Uint8Array.');
  }
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 2 || n < m || n > 255) {
    throw new RangeError('Invalid threshold parameters: require 2 <= M <= N <= 255.');
  }

  const len = secretBuffer.length;
  const shares = Array.from({ length: n }, (_, idx) => {
    const buf = Buffer.alloc(len + 1);
    buf[0] = idx + 1; // x-coordinate: 1..N (never 0)
    return buf;
  });

  // For each byte position, construct a random degree-(M-1) polynomial f(x)
  // where f(0) = secretBuffer[byteIdx], and evaluate at x = 1..N.
  for (let byteIdx = 0; byteIdx < len; byteIdx++) {
    const coeffs = crypto.randomBytes(m - 1);

    for (let i = 0; i < n; i++) {
      const x = i + 1;
      // Evaluate via Horner's method: a_{m-1}*x^{m-1} + ... + a_1*x + secretByte
      let y = 0;
      for (let k = m - 2; k >= 0; k--) {
        y = gfMul(y, x) ^ coeffs[k];
      }
      y = gfMul(y, x) ^ secretBuffer[byteIdx];
      shares[i][byteIdx + 1] = y;
    }

    coeffs.fill(0);
  }

  return shares;
}

/**
 * Reconstructs the original secret buffer from M or more shares using
 * Lagrange interpolation at x = 0 in GF(2^8).
 */
export function combineShares(shares) {
  if (!Array.isArray(shares) || shares.length < 2) {
    throw new Error('At least 2 shares are required for threshold reconstruction.');
  }

  const shareLen = shares[0].length;
  if (shareLen < 2) {
    throw new Error('Invalid share length.');
  }

  const seenX = new Set();
  for (const s of shares) {
    if (s.length !== shareLen) {
      throw new Error('All shares must have identical byte length.');
    }
    const x = s[0];
    if (x === 0) {
      throw new Error('Invalid share x-coordinate: 0 is reserved for the secret.');
    }
    if (seenX.has(x)) {
      throw new Error(`Duplicate share detected for participant index ${x}.`);
    }
    seenX.add(x);
  }

  const secretLen = shareLen - 1;
  const recovered = Buffer.alloc(secretLen);
  const m = shares.length;

  // Precompute Lagrange basis polynomials L_i(0) = prod_{j != i} (x_j / (x_j ^ x_i))
  const lagrangeAtZero = new Uint8Array(m);
  for (let i = 0; i < m; i++) {
    const xi = shares[i][0];
    let basis = 1;
    for (let j = 0; j < m; j++) {
      if (i === j) continue;
      const xj = shares[j][0];
      basis = gfMul(basis, gfDiv(xj, xj ^ xi));
    }
    lagrangeAtZero[i] = basis;
  }

  // Reconstruct each secret byte: sum_i (y_{i,b} * L_i(0))
  for (let byteIdx = 0; byteIdx < secretLen; byteIdx++) {
    let acc = 0;
    for (let i = 0; i < m; i++) {
      acc ^= gfMul(shares[i][byteIdx + 1], lagrangeAtZero[i]);
    }
    recovered[byteIdx] = acc;
  }

  return recovered;
}