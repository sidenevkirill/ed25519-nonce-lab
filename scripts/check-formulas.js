// scripts/check-formulas.js
// Проверка, что все формулы-картинки лежат в нужных папках.
// Запуск: node scripts/check-formulas.js

import { readdirSync, existsSync, statSync } from 'node:fs';
import { join, basename } from 'node:path';

// Ожидаемая структура: папка → список файлов
const EXPECTED = {
  'docs/formulas/01-keys': [
    'seed-to-a-h-scheme.png',
    'public-key-a-eq-aB.png',
    'verify-aB-eq-A.png',
    'key-expanded-a-h.png',
    'key-bad-only-scalar.png',
  ],
  'docs/formulas/02-scalar-mult': [
    'scalar-mult-3B.png',
    'scalar-mult-aB.png',
  ],
  'docs/formulas/03-point-add': [
    'point-add-PQ.png',
    'arith-2-plus-3.png',
  ],
  'docs/formulas/04-edwards': [
    'edwards-addition-law.png',
    'edwards25519-params.png',
    'edwards-twisted-equation.png',
  ],
  'docs/formulas/05-modular': [
    'mod-7-example.png',
  ],
  'docs/formulas/06-signing': [
    'sign-nonce-r-eq-HhM.png',
    'sign-R-eq-rB.png',
    'sign-k-eq-HRAM.png',
    'sign-S-eq-r-plus-ka.png',
    'sign-sigma-RS.png',
  ],
  'docs/formulas/07-verification': [
    'verify-SB-eq-R-plus-kA.png',
    'verify-R-and-A.png',
    'verify-expand-kA.png',
    'verify-factor-B.png',
  ],
  'docs/formulas/08-attack': [
    'attack-chain-scheme.png',
    'attack-known-nonce-recover-a.png',
    'attack-known-nonce-S-minus-r.png',
    'attack-reuse-two-equations.png',
    'attack-reuse-difference.png',
    'attack-reuse-recover-a.png',
  ],
  'docs/formulas/09-tor-v3': [
    'blinding-public-key.png',
    'blinding-derived-key.png',
    'vuln-nonce-q-eq-HC.png',
  ],
};

const ROOT = process.cwd();
let errors = 0;
let warnings = 0;

console.log('Проверка docs/formulas/...\n');

for (const [dir, expectedFiles] of Object.entries(EXPECTED)) {
  const fullDir = join(ROOT, dir);

  if (!existsSync(fullDir) || !statSync(fullDir).isDirectory()) {
    console.log(`✖ Папка отсутствует: ${dir}`);
    errors++;
    continue;
  }

  const actualFiles = readdirSync(fullDir).filter((f) => !f.startsWith('.'));

  // 1. Недостающие файлы
  for (const f of expectedFiles) {
    if (!actualFiles.includes(f)) {
      console.log(`✖ Нет файла: ${dir}/${f}`);
      errors++;
    }
  }

  // 2. Лишние файлы
  for (const f of actualFiles) {
    if (!expectedFiles.includes(f)) {
      console.log(`⚠ Лишний файл: ${dir}/${f}`);
      warnings++;
    }
  }

  if (expectedFiles.every((f) => actualFiles.includes(f)) &&
      actualFiles.every((f) => expectedFiles.includes(f))) {
    console.log(`✔ ${dir} — ${expectedFiles.length} файлов`);
  }
}

// 3. Проверка, что нет картинок вне ожидаемых папок
const formulasRoot = join(ROOT, 'docs/formulas');
if (existsSync(formulasRoot)) {
  const topEntries = readdirSync(formulasRoot, { withFileTypes: true });
  for (const e of topEntries) {
    if (e.isFile() && /\.(png|jpg|jpeg|gif|webp)$/i.test(e.name)) {
      console.log(`⚠ Картинка в корне docs/formulas/: ${e.name}`);
      warnings++;
    }
  }
}

console.log('\n---');
console.log(`Ошибок: ${errors}, предупреждений: ${warnings}`);
process.exit(errors > 0 ? 1 : 0);