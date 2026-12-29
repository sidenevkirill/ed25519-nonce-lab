// src/index.js
import { randomBytes } from '@noble/hashes/utils';
import { ed25519 } from '@noble/curves/ed25519';
import { expandSeed, publicKeyFromScalar, L, mod, computeK } from './crypto.js';
import { vulnerableSign, vulnerableSignFixedNonce } from './vulnerable.js';
import { recoverScalarKnownNonce, recoverScalarReusedNonce } from './attack.js';

const seed = randomBytes(32);
const message = new TextEncoder().encode('descriptor: onion-service-v3');

const { a: realA } = expandSeed(seed);
console.log('Реальный скаляр a =', realA.toString(16).slice(0, 16) + '...');

// ============================================================
// Сценарий C: предсказуемый nonce (как в GoBalance)
// ============================================================
console.log('\n--- Сценарий C: предсказуемый nonce (уязвимая реализация) ---');

const sig = vulnerableSign(seed, message);
console.log('R =', Buffer.from(sig.Rbytes).toString('hex').slice(0, 16) + '...');
console.log('S =', sig.S.toString(16).slice(0, 16) + '...');

const recovered = recoverScalarKnownNonce(sig.S, sig.r, sig.k);
console.log('Восстановленный a =', recovered.toString(16).slice(0, 16) + '...');
console.log('Совпадает?', recovered === realA);
console.log(
  'Публичный ключ совпадает?',
  Buffer.from(publicKeyFromScalar(recovered)).equals(Buffer.from(sig.Abytes))
);

// ============================================================
// Сценарий B: повтор nonce в двух подписях (реальный Ed25519)
// ============================================================
console.log('\n--- Сценарий B: повтор nonce (реальный Ed25519) ---');

const fixedR = 123456789n; // один и тот же r для двух сообщений
const msg1 = new TextEncoder().encode('message one');
const msg2 = new TextEncoder().encode('message two');

const sig1 = vulnerableSignFixedNonce(seed, msg1, fixedR);
const sig2 = vulnerableSignFixedNonce(seed, msg2, fixedR);

console.log('S1 =', sig1.S.toString(16).slice(0, 16) + '...');
console.log('S2 =', sig2.S.toString(16).slice(0, 16) + '...');
console.log('k1 =', sig1.k.toString(16).slice(0, 16) + '...');
console.log('k2 =', sig2.k.toString(16).slice(0, 16) + '...');

const recoveredB = recoverScalarReusedNonce(sig1.S, sig2.S, sig1.k, sig2.k);
console.log('Восстановленный a =', recoveredB.toString(16).slice(0, 16) + '...');
console.log('Совпадает?', recoveredB === realA);

// ============================================================
// Сценарий D: корректная подпись (с сохранённым h)
// ============================================================
console.log('\n--- Сценарий D: корректная подпись (настоящий Ed25519) ---');

const pubKey = ed25519.getPublicKey(seed);
const signature = ed25519.sign(message, seed); // 64 байта: R || S

// Разбираем подпись на R и S
const Rbytes = signature.slice(0, 32);
const Sbytes = signature.slice(32, 64);
let S = 0n;
for (let i = 31; i >= 0; i--) S = (S << 8n) | BigInt(Sbytes[i]);

// k = H(R || A || M) mod L — публично вычислимо
const k = computeK(Rbytes, pubKey, message);

console.log('R =', Buffer.from(Rbytes).toString('hex').slice(0, 16) + '...');
console.log('S =', S.toString(16).slice(0, 16) + '...');
console.log('k (публично) =', k.toString(16).slice(0, 16) + '...');

// Атакующий НЕ знает r. Он может попытаться восстановить a,
// только если угадает r. Формула a = (S - r) * k^-1 требует r.
// Без r уравнение имеет бесконечно много решений (по одному на каждый r).
console.log('\nАтакующий не знает r. Формула a = (S - r)·k⁻¹');
console.log('требует r, которое зависит от секретного префикса h.');
console.log('Без r восстановить a невозможно (задача дискретного логарифма).');

// Демонстрация: подставим "угаданный" r = 0 — получим мусор
const fakeR = 0n;
const fakeA = recoverScalarKnownNonce(S, fakeR, k);
console.log('Если подставить r=0, получим "a" =', fakeA.toString(16).slice(0, 16) + '...');
console.log('Совпадает с реальным?', fakeA === realA);