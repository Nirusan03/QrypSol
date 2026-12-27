import type { Finding, Severity } from '../engine/types.js';
import { type Topic, topicFor } from '../explain/index.js';
import type { Problem } from './problems.js';

const plural = (count: number, one: string): string => `${count} ${one}${count === 1 ? '' : 's'}`;

/** The result in one or two sentences, for someone who reads nothing else. */
export function verdict(findings: readonly Finding[]): string {
  if (findings.length === 0) return 'Nothing to fix. No rule matched the scanned files.';
  const count = (severity: Severity): number => findings.filter((finding) => finding.severity === severity).length;
  const [critical, high] = [count('CRITICAL'), count('HIGH')];
  const later = findings.length - critical;
  const rest = later - high;
  if (critical > 0) return `${plural(critical, 'problem')} can be used against you today${later > 0 ? `, and ${later} more ${later === 1 ? 'needs' : 'need'} attention after that` : ''}. Start with the first one below.`;
  if (high > 0) return `Nothing critical, but ${plural(high, 'serious problem')} to fix soon${rest > 0 ? ` and ${rest} to plan` : ''}.`;
  return `Nothing urgent. There ${rest === 1 ? 'is one thing' : `are ${rest} things`} to plan.`;
}

export interface Subject {
  topic: Topic;
  severity: Severity;
  /** `file:line` of every finding. */
  places: string[];
}

/** The most urgent subjects. Seven kinds of leaked keys are one subject, because the reason and the fix are the same. */
export function startHere(problems: readonly Problem[], limit = 3): Subject[] {
  const subjects = new Map<string, Subject>();
  for (const { finding, severity, places } of problems) {
    const topic = topicFor(finding.ruleId);
    if (!topic) continue;
    const known = subjects.get(topic.id);
    if (known) known.places.push(...places);
    else subjects.set(topic.id, { topic, severity, places: [...places] });
  }
  return [...subjects.values()].slice(0, limit);
}
