import type { Finding, Severity } from '../shared/api.js';

export const SEVERITIES: readonly Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
export const SEVERITY_LABEL: Record<Severity, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' };
export const AREA_LABEL: Record<Finding['category'], string> = { security: 'Security hygiene', quantum: 'Quantum readiness' };

export const plural = (count: number, one: string, many = `${one}s`): string => `${count.toLocaleString('en')} ${count === 1 ? one : many}`;
export const seconds = (ms: number): string => (ms < 10 ? 'under 0.01 s' : ms < 1000 ? `${(ms / 1000).toFixed(2)} s` : `${(ms / 1000).toFixed(1)} s`);

const DAY = 86_400_000;
export function when(iso: string, now = new Date()): string {
  const date = new Date(iso);
  const time = date.toLocaleTimeString('en', { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const midnight = (value: Date): number => new Date(value.getFullYear(), value.getMonth(), value.getDate()).getTime();
  const days = Math.round((midnight(now) - midnight(date)) / DAY);
  if (days === 0) return `Today, ${time}`;
  if (days === 1) return `Yesterday, ${time}`;
  return `${date.toLocaleDateString('en', { day: 'numeric', month: 'short', ...(date.getFullYear() === now.getFullYear() ? {} : { year: 'numeric' }) })}, ${time}`;
}

/** For the middle of a sentence. */
export const since = (iso: string, now?: Date): string => `since ${when(iso, now).replace(/^(?:Today|Yesterday)/, (day) => day.toLowerCase())}`;

/** "Signatures, key generation" */
export const list = (items: readonly string[]): string => items.map((item, index) => (index === 0 ? item : item.charAt(0).toLowerCase() + item.slice(1))).join(', ');

export interface Filter {
  text: string;
  severity: Severity | null;
  area: Finding['category'] | null;
}
export const NO_FILTER: Filter = { text: '', severity: null, area: null };

/** Every word has to occur somewhere in the finding. */
export function matches(finding: Finding, { text, severity, area }: Filter): boolean {
  if (severity && finding.severity !== severity) return false;
  if (area && finding.category !== area) return false;
  const words = text.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return true;
  const haystack = [finding.title, finding.subject, finding.file, finding.ruleId, finding.severity, finding.cwe].join(' ').toLowerCase();
  return words.every((word) => haystack.includes(word));
}

export const countBySeverity = (findings: readonly { severity: Severity }[]): Record<Severity, number> =>
  Object.fromEntries(SEVERITIES.map((severity) => [severity, findings.filter((finding) => finding.severity === severity).length])) as Record<Severity, number>;

/** Groups in the order in which the keys first appear. */
export function groupBy<T>(items: readonly T[], keyOf: (item: T) => string): [string, T[]][] {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const group = groups.get(keyOf(item));
    if (group) group.push(item);
    else groups.set(keyOf(item), [item]);
  }
  return [...groups];
}
