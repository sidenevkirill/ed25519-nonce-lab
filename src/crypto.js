// src/crypto.js
import { ed25519 } from '@noble/curves/ed25519';
import { sha512 } from '@noble/hashes/sha512';

export const L = ed25519.CURVE.n;          // порядок подгруппы
export const B = ed25519.ExtendedPoint.BASE;
export const mod = (x, m) => ((x % m) + m) % m;

export function modInverse(a, m) {
  a = mod(a, m);
  let [oldR, r] = [a, m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) throw new Error('Нет обратного элемента');
  return mod(oldS, m);
}

// Разбор seed → (a, h) как в RFC 8032
export function expandSeed(seed32) {
  const hash = sha512(seed32);
  const aBytes = hash.slice(0, 32);
  aBytes[0] &= 248;
  aBytes[31] &= 127;
  aBytes[31] |= 64;

  let a = 0n;
  for (let i = 31; i >= 0; i--) a = (a << 8n) | BigInt(aBytes[i]);

  // ВАЖНО: приводим к диапазону [1, L-1]
  a = mod(a, L);
  if (a === 0n) a = 1n;

  const h = hash.slice(32, 64);
  return { a, h, aBytes };
}

// Публичный ключ A = [a]B (32 байта)
export function publicKeyFromScalar(a) {
  const sc = mod(a, L);
  if (sc === 0n) throw new Error('Нулевой скаляр');
  return B.multiply(sc).toRawBytes();
}

// k = SHA-512(R || A || M) mod L
export function computeK(Rbytes, Abytes, message) {
  const data = new Uint8Array(Rbytes.length + Abytes.length + message.length);
  data.set(Rbytes, 0);
  data.set(Abytes, Rbytes.length);
  data.set(message, Rbytes.length + Abytes.length);
  const hash = sha512(data);
  let k = 0n;
  for (let i = 31; i >= 0; i--) k = (k << 8n) | BigInt(hash[i]);
  return mod(k, L);
}