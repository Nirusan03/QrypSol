import type { SourceFile } from '../types.js';
import type { Collector } from './collector.js';
import { scanGo } from './go.js';
import { scanJvm } from './jvm.js';
import { scanPhp } from './php.js';
import { scanRuby } from './ruby.js';
import { scanRust } from './rust.js';

/** Cryptography rules by file kind, for languages without a full parser. */
export const CODE_SCANNERS = {
  go: scanGo,
  java: (file, out) => scanJvm(file, out, 'java'),
  kotlin: (file, out) => scanJvm(file, out, 'kotlin'),
  rust: scanRust,
  php: scanPhp,
  ruby: scanRuby,
} satisfies Record<string, (file: SourceFile, out: Collector) => void>;
