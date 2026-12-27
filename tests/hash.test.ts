import { createHash, randomBytes } from 'node:crypto';
import { expect, it } from 'vitest';
import { sha256 } from '../src/engine/hash.js';

it('matches node:crypto at every length around a block, and for any text', () => {
  const samples = Array.from({ length: 200 }, (_, length) => randomBytes(length).toString('latin1'));
  samples.push('', 'abc', '\ud83d\udd10 \u00e9', '\ud800 lone', 'x'.repeat(1_000_003));
  for (const text of samples) expect(sha256(text)).toBe(createHash('sha256').update(text, 'utf8').digest('hex'));
});
