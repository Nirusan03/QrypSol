import { parseSeverity } from '../config.js';
import { UserError } from '../errors.js';
import { sha256 } from '../hash.js';
import { parsePlainYaml, type YamlEntry, type YamlMap, type YamlNode, type YamlScalar } from '../iac/yaml.js';
import { stripControl } from '../text.js';
import type { Category, Severity } from '../types.js';
import { compilePattern, PatternError } from './pattern.js';

/** One rule from a rules file. */
export interface CustomRule {
  /** As in the file. Findings carry it as `policy/<id>`. */
  id: string;
  title: string;
  severity: Severity;
  category: Category;
  /** Matches one line at a time. */
  pattern: RegExp;
  /** Gitignore patterns for the files to check. */
  fileGlobs: string[];
  message: string;
  remediation: string[];
  replacement?: string;
  cwe?: string;
  /** Also looks at comments. */
  includeComments: boolean;
  /** The match is a secret, so no report shows it. */
  secret: boolean;
}

export interface RulePack {
  name: string;
  /** Where the rules came from, as the user wrote it. */
  source: string;
  /** Hash of the file, so that others can tell which version of the rules ran. */
  sha256: string;
  rules: CustomRule[];
}

export const MAX_RULES_FILE_BYTES = 256 * 1024;
const MAX_RULES = 200;
const MAX_PROBLEMS = 10;

const PACK_KEYS = ['name', 'description', 'version', 'rules'];
const REQUIRED = ['id', 'title', 'severity', 'category', 'pattern', 'fileGlobs', 'message', 'remediation'];
const OPTIONAL = ['ignoreCase', 'includeComments', 'secret', 'replacement', 'cwe'];
const ID = /^[a-z0-9][a-z0-9.-]{0,79}$/;

export class RulesError extends UserError {}

const quote = (text: string): string => JSON.stringify(stripControl(text).slice(0, 80));

/** Collects every problem of a file, so that they can be fixed in one go. */
class Reader {
  readonly problems: string[] = [];

  constructor(
    private readonly source: string,
    private readonly text: string,
  ) {}

  problem(line: number, text: string): void {
    this.problems.push(`${this.source}:${line}: ${text}`);
  }

  fail(): never {
    const shown = this.problems.slice(0, MAX_PROBLEMS);
    const rest = this.problems.length - shown.length;
    throw new RulesError([`The rules in ${this.source} cannot be used:`, ...shown.map((text) => `  ${text}`), ...(rest > 0 ? [`  and ${rest} more`] : [])].join('\n'));
  }

  /** The entries of a map by key. Unknown and repeated keys are problems, because a typing error must not switch a rule off. */
  entries(node: YamlMap, allowed: readonly string[]): Map<string, YamlEntry> {
    const known = new Map<string, YamlEntry>();
    for (const entry of node.entries) {
      if (!allowed.includes(entry.key)) this.problem(entry.line, `there is no setting ${quote(entry.key)}. Use ${allowed.join(', ')}.`);
      else if (known.has(entry.key)) this.problem(entry.line, `"${entry.key}" is set twice.`);
      else known.set(entry.key, entry);
    }
    return known;
  }

  text1(entry: YamlEntry | undefined, max: number): string | undefined {
    if (!entry) return undefined;
    const { value } = entry;
    if (value.kind !== 'scalar' || value.value.trim() === '') {
      this.problem(entry.line, `"${entry.key}" has to be a text.`);
      return undefined;
    }
    const clean = stripControl(value.value).trim();
    if (clean.length > max) this.problem(entry.line, `"${entry.key}" is longer than ${max} characters.`);
    return clean;
  }

  /** A list of texts, or a single one. */
  texts(entry: YamlEntry | undefined, max: number): string[] {
    if (!entry) return [];
    const items: YamlNode[] = entry.value.kind === 'seq' ? entry.value.items : [entry.value];
    const texts = items.flatMap((item) => (item.kind === 'scalar' && item.value.trim() !== '' ? [stripControl(item.value).trim()] : []));
    if (texts.length === 0 || texts.length < items.length) this.problem(entry.line, `"${entry.key}" has to be a text or a list of texts.`);
    if (texts.some((text) => text.length > max)) this.problem(entry.line, `"${entry.key}" has an entry that is longer than ${max} characters.`);
    return texts;
  }

  flag(entry: YamlEntry | undefined): boolean {
    if (!entry) return false;
    const value = entry.value.kind === 'scalar' && !entry.value.quoted ? entry.value.value : '';
    if (value !== 'true' && value !== 'false') this.problem(entry.line, `"${entry.key}" has to be true or false.`);
    return value === 'true';
  }

  /** In double quotes, YAML reads backslashes itself, so `"\bfoo"` would silently become something else. */
  pattern(entry: YamlEntry | undefined, ignoreCase: boolean): RegExp | undefined {
    if (!entry) return undefined;
    const { value } = entry;
    if (value.kind !== 'scalar' || value.value === '') {
      this.problem(entry.line, '"pattern" has to be a text.');
      return undefined;
    }
    if (this.losesBackslash(value)) {
      this.problem(entry.line, 'the pattern is in double quotes, where YAML reads each backslash itself. Put it in single quotes.');
      return undefined;
    }
    try {
      return compilePattern(value.value, ignoreCase);
    } catch (error) {
      if (!(error instanceof PatternError)) throw error;
      this.problem(entry.line, `the pattern is not safe to run: ${error.message}.`);
      return undefined;
    }
  }

  private losesBackslash({ start, end }: YamlScalar): boolean {
    const raw = this.text.slice(start, end);
    return raw.startsWith('"') && /\\[^\\"]/.test(raw.replace(/\\\\/g, ''));
  }
}

/** `*.{js,ts}` to `*.js` and `*.ts`. Gitignore patterns have no such groups. */
function expandBraces(glob: string): string[] {
  const group = /^(.*?)\{([^{}]*)\}(.*)$/.exec(glob);
  if (!group) return [glob];
  const [, before = '', options = '', after = ''] = group;
  return options.split(',').flatMap((option) => expandBraces(`${before}${option}${after}`));
}

function globsOf(reader: Reader, entry: YamlEntry | undefined): string[] {
  const globs = reader.texts(entry, 200);
  if (!entry) return [];
  // Counted first, because each group multiplies the patterns.
  const variants = globs.map((glob) => [...glob.matchAll(/\{([^{}]*)\}/g)].reduce((count, [, options = '']) => count * options.split(',').length, 1));
  if (variants.reduce((sum, count) => sum + count, 0) > 200) reader.problem(entry.line, '"fileGlobs" stands for more than 200 patterns.');
  else {
    const expanded = globs.flatMap(expandBraces).map((glob) => glob.replace(/^(!?)\.\//, '$1/'));
    if (expanded.every((glob) => glob.startsWith('!'))) reader.problem(entry.line, '"fileGlobs" only excludes files. Add a pattern for the files to check, such as **.');
    else return expanded;
  }
  return [];
}

function ruleFrom(reader: Reader, node: YamlNode): CustomRule | undefined {
  if (node.kind !== 'map') {
    reader.problem(node.line, 'each rule has to be a group of settings that starts with "- id:".');
    return undefined;
  }
  const before = reader.problems.length;
  const entries = reader.entries(node, [...REQUIRED, ...OPTIONAL]);
  for (const key of REQUIRED) if (!entries.has(key)) reader.problem(node.line, `"${key}" is missing in this rule.`);

  const id = reader.text1(entries.get('id'), 80);
  if (id !== undefined && !ID.test(id)) reader.problem((entries.get('id') as YamlEntry).line, `the id ${quote(id)} may only have small letters, digits, dots and dashes.`);
  const title = reader.text1(entries.get('title'), 120);
  const severityText = reader.text1(entries.get('severity'), 20);
  const severity = severityText === undefined ? undefined : parseSeverity(severityText);
  if (severity === null) reader.problem((entries.get('severity') as YamlEntry).line, `"severity" has to be critical, high, medium or low, not ${quote(severityText ?? '')}.`);
  const category = reader.text1(entries.get('category'), 20);
  if (category !== undefined && category !== 'security' && category !== 'quantum') reader.problem((entries.get('category') as YamlEntry).line, `"category" has to be security or quantum, not ${quote(category)}.`);
  const pattern = reader.pattern(entries.get('pattern'), reader.flag(entries.get('ignoreCase')));
  const fileGlobs = globsOf(reader, entries.get('fileGlobs'));
  const message = reader.text1(entries.get('message'), 1000);
  const remediation = reader.texts(entries.get('remediation'), 500);
  const replacement = reader.text1(entries.get('replacement'), 200);
  const cwe = reader.text1(entries.get('cwe'), 20);
  if (cwe !== undefined && !/^CWE-\d{1,5}$/.test(cwe)) reader.problem((entries.get('cwe') as YamlEntry).line, `"cwe" has to look like CWE-79, not ${quote(cwe)}.`);
  const includeComments = reader.flag(entries.get('includeComments'));
  const secret = reader.flag(entries.get('secret'));

  if (reader.problems.length > before || !id || !title || !severity || !pattern || !message) return undefined;
  return { id, title, severity, category: category as Category, pattern, fileGlobs, message, remediation, includeComments, secret, ...(replacement ? { replacement } : {}), ...(cwe ? { cwe } : {}) };
}

/** Reads a rules file in YAML or JSON. Strict on purpose: a rule that is silently skipped would leave a gate open. */
export function parseRules(text: string, source: string): RulePack {
  const reader = new Reader(source, text);
  if (text.length > MAX_RULES_FILE_BYTES) {
    reader.problem(1, `the file is larger than ${MAX_RULES_FILE_BYTES / 1024} KB.`);
    return reader.fail();
  }
  const [root, extra] = parsePlainYaml(text);
  if (!root || root.kind !== 'map') {
    reader.problem(root?.line ?? 1, 'the file has to start with "rules:", followed by a list of rules.');
    return reader.fail();
  }
  if (extra) reader.problem(extra.line, 'this line does not belong to the rules above it. Check its indentation.');
  const entries = reader.entries(root, PACK_KEYS);
  const version = entries.get('version');
  if (version && !(version.value.kind === 'scalar' && version.value.value === '1')) reader.problem(version.line, '"version" is the version of this file format and has to be 1.');
  const name = reader.text1(entries.get('name'), 80) ?? source;
  reader.text1(entries.get('description'), 1000);

  const list = entries.get('rules');
  if (!list) reader.problem(root.line, '"rules" is missing.');
  else if (list.value.kind !== 'seq' || list.value.items.length === 0) reader.problem(list.line, '"rules" has to be a list with at least one rule.');
  const items = list?.value.kind === 'seq' ? list.value.items : [];
  if (items.length > MAX_RULES) reader.problem(list?.line ?? 1, `there are more than ${MAX_RULES} rules. Split the file.`);

  const rules: CustomRule[] = [];
  const lines = new Map<string, number>();
  for (const item of items.slice(0, MAX_RULES)) {
    const rule = ruleFrom(reader, item);
    if (!rule) continue;
    const first = lines.get(rule.id);
    if (first !== undefined) reader.problem(item.line, `the id "${rule.id}" is already used in line ${first}.`);
    lines.set(rule.id, item.line);
    rules.push(rule);
  }
  if (reader.problems.length > 0) reader.fail();
  return { name, source, sha256: sha256(text), rules };
}
