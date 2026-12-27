import type { FileKind } from '../engine/filetype.js';
import type { SecretScan } from '../engine/rules/secrets.js';
import type { SourceFile } from '../engine/types.js';

/** `safe` fixes are applied by --apply. The others change behaviour that only a person can judge. */
export type Tier = 'safe' | 'review-required';

/** Replaces the characters from `start` to `end`. An insertion has the same start and end. */
export interface Edit {
  start: number;
  end: number;
  text: string;
}

export interface Target {
  ruleId: string;
  line: number;
}

export interface Fix {
  /** ID of the fixer. */
  fixer: string;
  ruleId: string;
  tier: Tier;
  line: number;
  /** What changes, such as `MD5 to SHA-256`. Never contains a secret. */
  title: string;
  /** All of them belong together. Applying only some could break the file. */
  edits: Edit[];
  /** The findings that disappear. The fix is dropped unless the scanner reports every one of them. */
  targets: Target[];
  /** What to check, when it differs from the note of the fixer. */
  note?: string;
  /** Name of a variable that the code now reads. */
  env?: string;
}

export interface FixContext {
  file: SourceFile;
  kind: FileKind;
  secrets: SecretScan['matches'];
  /** Name of the environment variable for a secret. The same secret gets the same name in the whole project. */
  envName: (suggestion: string, secret: string) => string;
}

export interface Fixer {
  id: string;
  title: string;
  /** The rules whose findings it can fix. */
  ruleIds: readonly string[];
  tiers: readonly Tier[];
  /** What the person who applies it should know. */
  note: string;
  find: (context: FixContext) => Fix[];
}
