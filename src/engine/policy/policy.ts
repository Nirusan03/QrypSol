import type { FileKind } from '../filetype.js';
import { PathFilter } from '../ignore.js';
import { type CodeLanguage, maskCode } from '../lexer.js';
import type { RuleMeta } from '../rules/catalog.js';
import { looksRandom, type Span } from '../rules/secrets.js';
import { maskHashComments, maskPython } from '../text.js';
import type { RawFinding, SourceFile } from '../types.js';
import type { CustomRule, RulePack } from './rules.js';
import { RulesError } from './rules.js';

/** Findings of custom rules start with this, so they can never be mistaken for a built-in rule. */
export const POLICY_PREFIX = 'policy/';
export const isPolicyRule = (ruleId: string): boolean => ruleId.startsWith(POLICY_PREFIX);

/** Longer lines are minified code or data. The rest of such a line is not checked, and the result says so. */
const MAX_LINE = 2000;
/** Together with the limits in pattern.ts, this keeps a hostile file from stalling a scan. */
const MAX_MS_PER_FILE = 400;

const LANGUAGES: Partial<Record<FileKind, CodeLanguage>> = { js: 'go', go: 'go', java: 'java', kotlin: 'kotlin', rust: 'rust', php: 'php', ruby: 'ruby' };

/** Blanks comments, so that a rule does not report the text of a comment. JavaScript has the strings and comments of Go. */
function withoutComments(content: string, kind: FileKind): string {
  const language = LANGUAGES[kind];
  if (language) return maskCode(content, language).text;
  if (kind === 'python') return maskPython(content);
  return kind === 'config' || kind === 'shell' || kind === 'docker' || kind === 'nginx' ? maskHashComments(content) : content;
}

interface ActiveRule {
  rule: CustomRule;
  ruleId: string;
  meta: RuleMeta;
  files: PathFilter;
}

/** What a scan with custom rules has to say about itself. */
export interface PolicySummary {
  packs: { name: string; source: string; rules: number; sha256: string }[];
  /** Files with a line that is longer than the limit. */
  cutLines: string[];
  /** Rules that took too long on a file, as `rule in file`. */
  stopped: string[];
}

/** The rules from one or more files, ready to run. */
export class Policy {
  private readonly rules: ActiveRule[] = [];
  private readonly cutLines = new Set<string>();
  private readonly stopped: string[] = [];

  /** `root` is what every path of the scan starts with, and what the patterns in `fileGlobs` do not mention. */
  constructor(
    private readonly packs: readonly RulePack[],
    private readonly root = '',
  ) {
    const sources = new Map<string, string>();
    for (const { source, rules } of packs) {
      for (const rule of rules) {
        const other = sources.get(rule.id);
        if (other !== undefined) throw new RulesError(`The rule "${rule.id}" is in ${other} and in ${source}. Give one of them another id.`);
        sources.set(rule.id, source);
        const { title, category, severity, message, remediation, replacement, cwe } = rule;
        this.rules.push({
          rule,
          ruleId: `${POLICY_PREFIX}${rule.id}`,
          meta: { title, category, severity, why: message, fix: remediation, ...(replacement ? { replacement } : {}), ...(cwe ? { cwe } : {}) },
          files: new PathFilter(rule.fileGlobs),
        });
      }
    }
  }

  get ruleIds(): string[] {
    return this.rules.map(({ ruleId }) => ruleId);
  }

  get summary(): PolicySummary {
    return { packs: this.packs.map(({ name, source, rules, sha256 }) => ({ name, source, rules: rules.length, sha256 })), cutLines: [...this.cutLines], stopped: [...this.stopped] };
  }

  /** Runs the rules on one file. `redactions` are the places of matches that a report must not show. */
  check(file: SourceFile, kind: FileKind, disabledRules: ReadonlySet<string>): { findings: RawFinding[]; redactions: Span[] } {
    const findings: RawFinding[] = [];
    const redactions: Span[] = [];
    const path = file.path.startsWith(this.root) ? file.path.slice(this.root.length) : file.path;
    const applicable = this.rules.filter(({ ruleId, files }) => !disabledRules.has(ruleId) && files.ignoredBy(path) !== null);
    if (applicable.length === 0) return { findings, redactions };

    const original = file.content.split('\n');
    // Masking keeps every offset, so both versions have the same lines.
    const code = applicable.some(({ rule }) => !rule.includeComments) ? withoutComments(file.content, kind).split('\n') : original;
    for (const { rule, ruleId, meta } of applicable) {
      const lines = rule.includeComments ? original : code;
      const deadline = Date.now() + MAX_MS_PER_FILE;
      let offset = 0;
      for (let index = 0; index < lines.length; index++) {
        const line = lines[index] as string;
        if (line.length > MAX_LINE) this.cutLines.add(file.path);
        let found = false;
        rule.pattern.lastIndex = 0;
        for (const match of line.slice(0, MAX_LINE).matchAll(rule.pattern)) {
          found = true;
          for (const span of hiddenIn(match[0], rule.secret)) redactions.push({ start: offset + match.index + span.start, end: offset + match.index + span.end, keep: 0 });
        }
        if (found) findings.push({ ruleId, file: file.path, line: index + 1, severity: rule.severity, meta });
        offset += (original[index] as string).length + 1;
        if ((line.length > 200 || index % 64 === 0) && Date.now() > deadline && index + 1 < lines.length) {
          this.stopped.push(`${ruleId} in ${file.path}`);
          break;
        }
      }
    }
    return { findings, redactions };
  }
}

/** A rule for a company's own tokens also matches the token. What looks like one is masked, even when the rule does not say so. */
function hiddenIn(match: string, secret: boolean): { start: number; end: number }[] {
  if (secret) return [{ start: 0, end: match.length }];
  return [...match.matchAll(/[\w+/=-]{16,}/g)].filter(([text]) => looksRandom(text)).map((token) => ({ start: token.index, end: token.index + token[0].length }));
}
