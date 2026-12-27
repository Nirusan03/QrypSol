import type { Finding, ScanResult } from '../engine/types.js';
import { describeTargets, describeTransition, transitionFor } from './nist.js';

export interface RoadmapItem {
  ruleId: string;
  title: string;
  /** The algorithms, protocols or packages, such as `RSA-2048`. */
  subjects: string[];
  count: number;
  /** The first place, as `file:line`. */
  example: string;
  /** What NIST says about it today. */
  deadline: string;
  targets: readonly string[];
}

export interface RoadmapPhase {
  name: 'Immediate' | 'Short-term' | 'Pre-2030';
  when: string;
  /** Why these items share a phase. */
  reason: string;
  items: RoadmapItem[];
}

/** Rules about keeping data secret. What is recorded today can be decrypted later, so these cannot wait for the deadline. */
const CONFIDENTIALITY = new Set(['pqc/ecdh', 'pqc/dh', 'pqc/rsa-encryption', 'pqc/rsa-keygen', 'pqc/ec-keygen', 'pqc/tls-1.2', 'pqc/tls-classical-kex']);

const PHASES: readonly Omit<RoadmapPhase, 'items'>[] = [
  { name: 'Immediate', when: 'In the next 30 days', reason: 'Broken today, or no longer allowed by NIST. This needs no quantum computer to attack.' },
  { name: 'Short-term', when: 'In the next 12 months', reason: 'Protects the secrecy of data. Whoever records the traffic now can decrypt it once a large quantum computer exists.' },
  { name: 'Pre-2030', when: 'Before the end of 2030', reason: 'Signatures and certificates. They cannot be forged in the past, but every system that checks them has to be ready first.' },
];

function phaseOf(ruleId: string, status: string): RoadmapPhase['name'] {
  if (status !== 'acceptable') return 'Immediate';
  return CONFIDENTIALITY.has(ruleId) ? 'Short-term' : 'Pre-2030';
}

/** Sorts every finding about cryptography into three phases, one line per rule. */
export function buildRoadmap({ findings, scannedAt }: Pick<ScanResult, 'findings' | 'scannedAt'>): RoadmapPhase[] {
  const now = new Date(scannedAt);
  const phases = PHASES.map((phase): RoadmapPhase => ({ ...phase, items: [] }));
  const items = new Map<string, RoadmapItem>();
  for (const finding of findings) {
    const { ruleId, subject = '' } = finding;
    const transition = transitionFor(ruleId, subject, now);
    if (!transition) continue;
    const name = phaseOf(ruleId, transition.status);
    // One rule can be in two phases: RSA-1024 has to go now, and RSA-2048 later.
    const key = `${name}\0${ruleId}`;
    let item = items.get(key);
    if (!item) {
      item = { ruleId, title: finding.title, subjects: [], count: 0, example: place(finding), deadline: describeTransition(transition), targets: describeTargets(transition) };
      items.set(key, item);
      phases.find((phase) => phase.name === name)?.items.push(item);
    }
    item.count++;
    for (const part of subject.split(', ')) if (part && !item.subjects.includes(part)) item.subjects.push(part);
  }
  return phases;
}

const place = ({ file, line }: Finding): string => `${file}:${line}`;
