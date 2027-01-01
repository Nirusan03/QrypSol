import { rateCredential } from '../iac/audit.js';
import type { AgentRuleId } from '../rules/agent-catalog.js';
import type { Span } from '../rules/secrets.js';
import type { RawFinding, Severity, SourceFile } from '../types.js';

/** Collects the findings of one file. Shared by the readers for JavaScript, Python and settings files. */
export class AgentReport {
  readonly findings: RawFinding[] = [];
  readonly redactions: Span[] = [];
  private readonly seen = new Set<string>();

  constructor(readonly file: SourceFile) {}

  add(ruleId: AgentRuleId, line: number, subject: string, severity?: Severity): void {
    // One place can be reached in several ways, and one finding is enough.
    const key = `${ruleId}\0${line}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    this.findings.push({ ruleId, file: this.file.path, line, subject, ...(severity ? { severity } : {}) });
  }

  /** Reports a credential that is written into the file, and masks it. The offsets are those of the value. */
  credential(name: string, value: string, line: number, start: number, end: number): void {
    // `Bearer x` is a token with a word in front of it.
    const token = /^(?:Bearer|Basic|token)\s+(\S+)$/i.exec(value)?.[1];
    const severity = rateCredential(token ? 'token' : name, token ?? value);
    if (!severity) return;
    this.redactions.push({ start, end, keep: 0 });
    this.add('agent/shared-credential', line, `${name} is written into the file`, severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH');
  }

  /** Reports a variable whose name says that it holds an administrator's key. */
  powerful(name: string, line: number): void {
    if (isPowerful(name)) this.add('agent/shared-credential', line, `${name} looks like the key of an administrator`, 'MEDIUM');
  }
}

const POWERFUL = /(?:^|_)(?:ADMIN|ROOT|MASTER|SUPERUSER|SERVICE_ROLE|OWNER)(?:_|$)/;
const KEY_WORD = /KEY|TOKEN|SECRET|PASSWORD|PASS|CREDENTIAL|URL|DSN/;
export const isPowerful = (name: string): boolean => name.length <= 100 && POWERFUL.test(name.toUpperCase()) && KEY_WORD.test(name.toUpperCase());

/** Names of functions that check or clean a value. A function with such a name is trusted, because its body can be anywhere. */
export const CHECKING_NAME = /(?:safe|sanit|valid|escape|quote|assert|allow|within|inside|contain|check|verify|authori[sz]e|permit|guard|ensure)/i;

/** Parameters and variables that hold what somebody typed. */
export const OUTSIDE_NAME = /^(?:(?:user|customer|visitor|client|guest|external)_?(?:input|message|msg|question|prompt|query|text|comment|content|request|bio|name|data)|question|user_?query)$/i;
/** Only outside text when they are parameters of a function. */
export const OUTSIDE_PARAMETER = /^(?:input|message|msg|query|text|comment|content|prompt)$/i;

export const SQL_START = /\b(?:select\s[^;]{0,400}?\sfrom|insert\s+into|update\s[^;]{0,200}?\sset|delete\s+from|drop\s+(?:table|database)|alter\s+table|create\s+table|truncate\s+table)\b/i;
export const SQL_NAME = /^(?:sql|query|statement|stmt|sql_?query|raw_?query|raw_?sql)$/i;

/** Signs that an MCP server checks who is calling. */
export const HAS_LOGIN = /requireBearerAuth|mcpAuthRouter|bearer|authenticat|authori[sz]ation|verify_?(?:access_?)?token|jwt|passport|oauth|x-api-key|token_verifier|AuthSettings|auth\s*=/i;

export const isLocalHost = (host: string): boolean => /^(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?|host\.docker\.internal)$/i.test(host);
/** The host of an http:// address that is not on this computer. */
export function remoteHttpHost(url: string): string | undefined {
  const host = /^http:\/\/(\[[^\]]{1,60}\]|[^/:?#\s]{1,253})/i.exec(url)?.[1];
  return host && !isLocalHost(host) ? host : undefined;
}
