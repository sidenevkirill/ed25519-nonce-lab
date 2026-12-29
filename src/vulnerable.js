// src/vulnerable.js
import { sha512 } from '@noble/hashes/sha512';
import { B, L, mod, computeK, publicKeyFromScalar } from './crypto.js';

// ВНИМАНИЕ: намеренно уязвимая реализация.
// Префикс h не используется, nonce зависит только от сообщения и константы.
export function vulnerableSign(seed32, message) {
  const hash = sha512(seed32);
  const aBytes = hash.slice(0, 32);
  aBytes[0] &= 248;
  aBytes[31] &= 127;
  aBytes[31] |= 64;
  let a = 0n;
  for (let i = 31; i >= 0; i--) a = (a << 8n) | BigInt(aBytes[i]);
  a = mod(a, L);

  // ОШИБКА: h потерян. Nonce = SHA-512("CONSTANT" || M)
  const nonceInput = new Uint8Array(8 + message.length);
  nonceInput.set(new TextEncoder().encode('CONSTANT'), 0);
  nonceInput.set(message, 8);

  const nonceHash = sha512(nonceInput);
  let r = 0n;
  for (let i = 31; i >= 0; i--) r = (r << 8n) | BigInt(nonceHash[i]);
  r = mod(r, L);

  const Rbytes = B.multiply(r).toRawBytes();
  const Abytes = publicKeyFromScalar(a);
  const k = computeK(Rbytes, Abytes, message);
  const S = mod(r + k * a, L);

  return { Rbytes, S, k, r, a, Abytes };
}

// ВНИМАНИЕ: намеренно уязвимая функция — фиксированный nonce.
// Используется только для демонстрации повтора nonce.
export function vulnerableSignFixedNonce(seed32, message, fixedR) {
  const hash = sha512(seed32);
  const aBytes = hash.slice(0, 32);
  aBytes[0] &= 248;
  aBytes[31] &= 127;
  aBytes[31] |= 64;
  let a = 0n;
  for (let i = 31; i >= 0; i--) a = (a << 8n) | BigInt(aBytes[i]);
  a = mod(a, L);

  const r = mod(fixedR, L);
  const Rbytes = B.multiply(r).toRawBytes();
  const Abytes = publicKeyFromScalar(a);
  const k = computeK(Rbytes, Abytes, message);
  const S = mod(r + k * a, L);

  return { Rbytes, S, k, r, a, Abytes };
}