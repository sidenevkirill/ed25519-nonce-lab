// test/test.js
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from '@noble/hashes/utils';
import { expandSeed } from '../src/crypto.js';
import { vulnerableSign } from '../src/vulnerable.js';
import { recoverScalarKnownNonce, recoverScalarReusedNonce } from '../src/attack.js';

test('предсказуемый nonce → восстановление скаляра', () => {
  const seed = randomBytes(32);
  const { a } = expandSeed(seed);
  const msg = new TextEncoder().encode('test message');
  const sig = vulnerableSign(seed, msg);

  const recovered = recoverScalarKnownNonce(sig.S, sig.r, sig.k);
  assert.equal(recovered, a, 'Скаляр должен восстановиться');
});

test('повтор nonce → восстановление скаляра из двух подписей', () => {
  const S1 = 1000n, S2 = 700n, k1 = 300n, k2 = 200n, L = 1000003n;
  // a = (S1-S2)/(k1-k2) = 300/100 = 3
  const a = recoverScalarReusedNonce(S1, S2, k1, k2);
  assert.equal(a, 3n);
});