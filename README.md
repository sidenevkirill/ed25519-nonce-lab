# ed25519-nonce-lab

![CI](https://github.com/sidenevkirill/ed25519-nonce-lab/actions/workflows/ci.yaml/badge.svg)

> **Только для обучения и демонстрации.**
> Код в `src/vulnerable.js` **намеренно уязвим** (предсказуемый nonce).
> Не используйте его в продакшене и не применяйте к чужим сервисам.

Учебный стенд: демонстрация восстановления секретного скаляра Ed25519
при предсказуемом или повторно использованном nonce.

## Установка

```bash
npm install
```

## Формулы

### Ключи
![seed → (a, h)](docs/formulas/01-keys/seed-to-a-h-scheme.png)
![A = [a]B](docs/formulas/01-keys/public-key-a-eq-aB.png)
![[a]B ≟ A](docs/formulas/01-keys/verify-aB-eq-A.png)
![K = (a, h)](docs/formulas/01-keys/key-expanded-a-h.png)
![K_bad = a](docs/formulas/01-keys/key-bad-only-scalar.png)

### Умножение точки на число
![3B = B + B + B](docs/formulas/02-scalar-mult/scalar-mult-3B.png)
![[a]B](docs/formulas/02-scalar-mult/scalar-mult-aB.png)

### Сложение точек
![P + Q = R](docs/formulas/03-point-add/point-add-PQ.png)
![2 + 3 = 5](docs/formulas/03-point-add/arith-2-plus-3.png)

### Кривые Эдвардса
![Закон сложения](docs/formulas/04-edwards/edwards-addition-law.png)
![Параметры Edwards25519](docs/formulas/04-edwards/edwards25519-params.png)
![Twisted Edwards](docs/formulas/04-edwards/edwards-twisted-equation.png)

### Арифметика по модулю
![5 + 4 ≡ 2 (mod 7)](docs/formulas/05-modular/mod-7-example.png)

### Подпись Ed25519
![r = H(h ‖ M) mod L](docs/formulas/06-signing/sign-nonce-r-eq-HhM.png)
![R = [r]B](docs/formulas/06-signing/sign-R-eq-rB.png)
![k = H(R ‖ A ‖ M) mod L](docs/formulas/06-signing/sign-k-eq-HRAM.png)
![S = (r + k·a) mod L](docs/formulas/06-signing/sign-S-eq-r-plus-ka.png)
![σ = (R, S)](docs/formulas/06-signing/sign-sigma-RS.png)

### Проверка подписи
![[S]B = R + [k]A](docs/formulas/07-verification/verify-SB-eq-R-plus-kA.png)
![R = [r]B, A = [a]B](docs/formulas/07-verification/verify-R-and-A.png)
![[S]B = [r]B + [ka]B](docs/formulas/07-verification/verify-expand-kA.png)
![[S]B = [r + ka]B](docs/formulas/07-verification/verify-factor-B.png)

### Атака
![Цепочка атаки](docs/formulas/08-attack/attack-chain-scheme.png)
![a = (S − r)k⁻¹](docs/formulas/08-attack/attack-known-nonce-recover-a.png)
![S − r = ka](docs/formulas/08-attack/attack-known-nonce-S-minus-r.png)
![S₁ = r + k₁a, S₂ = r + k₂a](docs/formulas/08-attack/attack-reuse-two-equations.png)
![S₂ − S₁ = (k₂ − k₁)a](docs/formulas/08-attack/attack-reuse-difference.png)
![a = (S₂ − S₁)(k₂ − k₁)⁻¹](docs/formulas/08-attack/attack-reuse-recover-a.png)

### Tor v3: blinding и уязвимость
![A′ = [ab]B = [b]A](docs/formulas/09-tor-v3/blinding-public-key.png)
![A′ = [a′]B](docs/formulas/09-tor-v3/blinding-derived-key.png)
![q = H(C)](docs/formulas/09-tor-v3/vuln-nonce-q-eq-HC.png)