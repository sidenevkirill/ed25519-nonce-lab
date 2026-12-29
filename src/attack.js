import { L, mod, modInverse } from './crypto.js';

// Атака 1: nonce известен (или предсказуем)
export function recoverScalarKnownNonce(S, r, k) {
  const kInv = modInverse(k, L);
  return mod((S - r) * kInv, L);
}

// Атака 2: повтор nonce в двух подписях
export function recoverScalarReusedNonce(S1, S2, k1, k2) {
  const dS = mod(S1 - S2, L);
  const dK = mod(k1 - k2, L);
  return mod(dS * modInverse(dK, L), L);
}