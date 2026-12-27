import type { IacRuleId } from '../rules/iac-catalog.js';
import { hasKnownFormat, looksRandom, type Span } from '../rules/secrets.js';
import { stripControl } from '../text.js';
import type { RawFinding, Severity, SourceFile } from '../types.js';
import { mergedMaps, TEMPLATE, type YamlEntry, type YamlNode } from './yaml.js';

export interface Detail {
  severity?: Severity;
  subject?: string;
  /** Corrected code for this place. */
  example: string;
}

/** Collects the findings of one file, and everything in it that a report must not show. */
export class Audit {
  readonly findings: RawFinding[] = [];
  readonly redactions: Span[] = [];

  private readonly seen = new Set<YamlNode>();

  constructor(readonly file: SourceFile) {}

  private isNew(node: YamlNode): boolean {
    return this.seen.size < this.seen.add(node).size;
  }

  /** The items of a list. A list that several places share through an anchor is returned once. */
  items(node: YamlNode | undefined): YamlNode[] {
    return node?.kind === 'seq' && this.isNew(node) ? node.items : [];
  }

  /** The entries of a map and of the maps merged into it, each once. */
  entries(node: YamlNode | undefined): YamlEntry[] {
    return mergedMaps(node).filter((map) => this.isNew(map)).flatMap((map) => map.entries);
  }

  report(ruleId: IacRuleId, line: number, { severity, subject, example }: Detail): void {
    this.findings.push({
      ruleId,
      file: this.file.path,
      line,
      ...(severity ? { severity } : {}),
      ...(subject ? { subject: label(subject, 120) } : {}),
      example: example.split('\n').map((text) => label(text, 200)).join('\n'),
    });
  }

  /** Masks a value, whether or not it leads to a finding. */
  hide(start: number, end: number): void {
    if (end > start) this.redactions.push({ start, end, keep: 0 });
  }

  /** Checks one `name = value` pair of an environment or a setting. The offsets are those of the value. */
  credential(name: string, value: string, line: number, start: number, end: number, example: string, options: { fallback?: boolean } = {}): void {
    const severity = rateCredential(name, value);
    if (!severity) return;
    this.hide(start, end);
    // A default is used only where nobody set the variable.
    this.report('iac/hardcoded-secret', line, { severity: options.fallback ? 'MEDIUM' : severity, subject: options.fallback ? `${name} has a default` : name, example });
  }
}

const label = (text: string, max: number): string => {
  const clean = stripControl(text).replaceAll(TEMPLATE, '');
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
};

const CREDENTIAL =
  /(?:^|[_.-])(?:password|passwd|passphrase|pass|pwd|secret|secret_string|token|credentials?|api_?key|(?:access|secret|private|encryption|signing|master|auth|account|license)_?key|secret_key_base)$/;
const PUBLIC = /public|publishable|anon/;
const URL_WITH_PASSWORD = /^[a-z][a-z0-9+.-]{1,30}:\/\/[^\s:/@]{0,64}:([^\s@/]{1,128})@/i;
/** Switches, numbers, paths, references and obvious placeholders. */
const NOT_A_SECRET =
  /^(?:true|false|null|none|nil|yes|no|on|off|\d{1,5})$|^(?:\/|\.{1,2}\/|file:|vault:|arn:|https?:)|^your[_-]|<[^>]{0,100}>|x{4}|\*{3}|\.{3}|\{\{|\ue000|placeholder|redacted/i;
const REFERENCE = /\$[A-Za-z_{(]/;

/** Splits camelCase, so `dbPassword` and `DB_PASSWORD` look the same. */
export function isCredentialName(name: string): boolean {
  if (name.length > 200) return false;
  const words = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  return CREDENTIAL.test(words) && !PUBLIC.test(words);
}

export function rateCredential(name: string, value: string): Severity | null {
  if (value === '' || REFERENCE.test(value)) return null;
  const inUrl = URL_WITH_PASSWORD.exec(value)?.[1];
  if (inUrl) return NOT_A_SECRET.test(inUrl) ? null : 'HIGH';
  if (NOT_A_SECRET.test(value)) return null;
  if (hasKnownFormat(value)) return 'CRITICAL';
  if (!isCredentialName(name)) return null;
  return looksRandom(value) ? 'CRITICAL' : 'HIGH';
}
