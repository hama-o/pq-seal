import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { splitSecret, combineShares } from '../src/shamir.js';

// Independent reference GF(2^8) implementation (AES polynomial 0x11b)
// used strictly inside this test to cross-verify polynomial evaluation & recovery.
const REF_EXP = new Uint8Array(512);
const REF_LOG = new Uint8Array(256);
(function initRef() {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    REF_EXP[i] = x;
    REF_EXP[i + 255] = x;
    REF_LOG[x] = i;
    const x2 = (x << 1) ^ (x & 0x80 ? 0x11b : 0);
    x = (x2 ^ x) & 0xff;
  }
})();

function refMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return REF_EXP[REF_LOG[a] + REF_LOG[b]];
}

console.log('Running pq-seal Shamir GF(2^8) reference & differential tests...');

// 1. Differential test: construct deterministic shares using independent reference GF(2^8)
//    polynomial f(x) = a2*x^2 + a1*x + secret, then recover with table-free combineShares().
{
  const secret = Buffer.from([0x00, 0x01, 0x57, 0x83, 0xc1, 0x7f, 0x80, 0xff]);
  const a1 = Buffer.from([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0]);
  const a2 = Buffer.from([0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]);

  const refShares = [1, 2, 3, 7, 42, 200, 255].map((x) => {
    const share = Buffer.alloc(1 + secret.length);
    share[0] = x;
    for (let b = 0; b < secret.length; b++) {
      const y = refMul(refMul(a2[b], x) ^ a1[b], x) ^ secret[b];
      share[b + 1] = y;
    }
    return share;
  });

  // Any 3 shares must reconstruct the exact secret
  const subsets = [
    [refShares[0], refShares[1], refShares[2]],
    [refShares[0], refShares[3], refShares[6]],
    [refShares[2], refShares[4], refShares[5]],
    [refShares[6], refShares[5], refShares[4], refShares[0]], // > M shares
  ];

  for (const subset of subsets) {
    const recovered = combineShares(subset);
    assert.deepEqual(recovered, secret, 'Reference-constructed shares failed to reconstruct');
  }
  console.log('[PASS] Shamir 1: Table-free combineShares matches independent reference GF(2^8) vectors');
}

// 2. Round-trip across all byte values (0x00..0xFF) and multiple M-of-N policies
{
  const allBytes = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
  const policies = [
    [2, 2],
    [2, 3],
    [3, 5],
    [5, 8],
    [10, 15],
  ];

  for (const [m, n] of policies) {
    const shares = splitSecret(allBytes, m, n);
    assert.equal(shares.length, n);
    assert.deepEqual(combineShares(shares.slice(0, m)), allBytes);
    assert.deepEqual(combineShares(shares.slice(n - m, n)), allBytes);
    assert.deepEqual(combineShares(shares), allBytes);
  }
  console.log('[PASS] Shamir 2: All 256 byte values round-trip cleanly across M-of-N policies');
}

// 3. Max participant boundary (N = 255, M = 3)
{
  const secret = crypto.randomBytes(32);
  const shares = splitSecret(secret, 3, 255);
  assert.equal(shares.length, 255);
  assert.equal(shares[0][0], 1);
  assert.equal(shares[254][0], 255);
  assert.deepEqual(combineShares([shares[0], shares[127], shares[254]]), secret);
  console.log('[PASS] Shamir 3: Maximum N=255 boundary (x=1, x=128, x=255) verified');
}

// 4. Input validation & error handling
{
  const validShares = splitSecret(Buffer.from('hello-secret'), 2, 3);

  assert.throws(() => splitSecret('not-a-buffer', 2, 3), /Buffer or Uint8Array/);
  assert.throws(() => splitSecret(Buffer.from('abc'), 1, 3), /Invalid threshold/);
  assert.throws(() => splitSecret(Buffer.from('abc'), 4, 3), /Invalid threshold/);
  assert.throws(() => splitSecret(Buffer.from('abc'), 2, 256), /Invalid threshold/);

  assert.throws(() => combineShares([validShares[0]]), /At least 2 shares/);
  assert.throws(() => combineShares([validShares[0], validShares[0]]), /Duplicate share/);

  const zeroX = Buffer.from(validShares[0]);
  zeroX[0] = 0;
  assert.throws(() => combineShares([zeroX, validShares[1]]), /0 is reserved/);

  assert.throws(
    () => combineShares([validShares[0], validShares[1].subarray(0, 4)]),
    /identical byte length/
  );
  console.log('[PASS] Shamir 4: Invalid parameters, duplicate shares & x=0 rejected');
}

console.log('\nAll pq-seal Shamir GF(2^8) reference tests passed successfully.');