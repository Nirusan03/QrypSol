import type { ControlStatus } from '../compliance/posture.js';
import { SEVERITIES, type Severity } from '../engine/types.js';
import type { NotifySummary } from './summary.js';

export const NOTIFY_FORMATS = ['slack', 'discord', 'teams', 'generic'] as const;
export type NotifyFormat = (typeof NOTIFY_FORMATS)[number];

const MAX_NAME = 80;
const shorten = (text: string): string => (text.length > MAX_NAME ? `${text.slice(0, MAX_NAME - 1)}…` : text);
const capitalize = (text: string): string => `${text.charAt(0)}${text.slice(1).toLowerCase()}`;

const STATUS: Record<ControlStatus, string> = { pass: 'pass', warn: 'warnings', fail: 'fail', 'not-assessed': 'not checked' };

/** Red when the gate failed or something critical is open, green when there is nothing to do. */
function color({ counts, gate }: NotifySummary): number {
  if (gate.failed || counts.CRITICAL > 0) return 0xdc3c3d;
  if (counts.HIGH > 0) return 0xf18a59;
  return counts.MEDIUM + counts.LOW > 0 ? 0xfbb315 : 0x0aac23;
}

function headline({ gate, counts }: NotifySummary): string {
  if (gate.failed) return `Gate failed: findings of ${gate.threshold?.toLowerCase() ?? 'the set'} severity${gate.threshold === 'CRITICAL' ? '' : ' or worse'} are open.`;
  const total = SEVERITIES.reduce((sum, severity) => sum + counts[severity], 0);
  if (gate.threshold) return `Gate passed with ${total} ${total === 1 ? 'finding' : 'findings'} below ${gate.threshold.toLowerCase()}.`;
  return total === 0 ? 'No findings.' : `${total} ${total === 1 ? 'finding is' : 'findings are'} open.`;
}

/** The parts of a message as label and lines. Every service shows the same ones. */
function parts(summary: NotifySummary, code: (text: string) => string): { label: string; lines: string[]; short: boolean }[] {
  const { scores, counts, compliance, topRules } = summary;
  const grade = ({ grade: letter, score }: { grade: string; score: number }): string => `${letter} (${score} of 100)`;
  return [
    { label: 'Security hygiene', lines: [grade(scores.security)], short: true },
    { label: 'Quantum readiness', lines: [grade(scores.quantum)], short: true },
    { label: 'Findings', lines: [SEVERITIES.map((severity: Severity) => `${capitalize(severity)} ${counts[severity]}`).join(', ')], short: false },
    {
      label: 'Compliance',
      lines: compliance.map(({ name, status, controls }) => `${name}: ${STATUS[status]} (${controls.fail} fail, ${controls.warn} warn, ${controls.pass} pass)`),
      short: false,
    },
    { label: 'Top rules', lines: topRules.map(({ ruleId, severity, count }) => `${code(ruleId)}: ${count} (${severity.toLowerCase()})`), short: false },
  ].filter(({ lines }) => lines.length > 0);
}

const nameOf = ({ project, repository }: NotifySummary, escape: (text: string) => string): string =>
  escape(shorten(repository && !repository.endsWith(`/${project}`) ? `${repository}, ${project}` : (repository ?? project)));
const footer = ({ filesScanned, qrypsolVersion }: NotifySummary): string => `QrypSol ${qrypsolVersion}. ${filesScanned} ${filesScanned === 1 ? 'file' : 'files'} scanned. Code and file names stay on the machine.`;

/** Slack reads links and mentions between angle brackets. */
const slackEscape = (text: string): string => text.replace(/[&<>]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[ch] as string).replace(/[`*_~]/g, ' ');
const markdownEscape = (text: string): string => text.replace(/[\\`*_~|[\]()<>#@]/g, '\\$&');

function slack(summary: NotifySummary): object {
  const section = (text: string): object => ({ type: 'section', text: { type: 'mrkdwn', text } });
  const all = parts(summary, (text) => `\`${text}\``);
  const short = all.filter((part) => part.short);
  const name = nameOf(summary, slackEscape);
  return {
    text: `QrypSol: ${name}. ${headline(summary)}`,
    blocks: [
      { type: 'header', text: { type: 'plain_text', text: `QrypSol: ${name}`.slice(0, 150) } },
      section(`${summary.gate.failed ? ':red_circle: ' : ''}${headline(summary)}`),
      { type: 'section', fields: short.map(({ label, lines }) => ({ type: 'mrkdwn', text: `*${label}*\n${lines.join('\n')}` })) },
      ...all.filter((part) => !part.short).map(({ label, lines }) => section(`*${label}*\n${lines.join('\n')}`)),
      { type: 'context', elements: [{ type: 'mrkdwn', text: footer(summary) }] },
    ],
  };
}

function discord(summary: NotifySummary): object {
  return {
    username: 'QrypSol',
    // Without this, a folder named @everyone would ring every phone in the channel.
    allowed_mentions: { parse: [] },
    embeds: [
      {
        title: `QrypSol: ${nameOf(summary, markdownEscape)}`.slice(0, 256),
        description: headline(summary),
        color: color(summary),
        fields: parts(summary, (text) => `\`${text}\``).map(({ label, lines, short }) => ({ name: label, value: lines.join('\n').slice(0, 1024), inline: short })),
        footer: { text: footer(summary) },
        timestamp: summary.scannedAt,
      },
    ],
  };
}

function teams(summary: NotifySummary): object {
  const block = (text: string, extra: object = {}): object => ({ type: 'TextBlock', text, wrap: true, ...extra });
  const all = parts(summary, (text) => text);
  return {
    type: 'message',
    attachments: [
      {
        contentType: 'application/vnd.microsoft.card.adaptive',
        contentUrl: null,
        content: {
          $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
          type: 'AdaptiveCard',
          version: '1.4',
          body: [
            block(`QrypSol: ${nameOf(summary, markdownEscape)}`, { size: 'Large', weight: 'Bolder' }),
            block(headline(summary), summary.gate.failed ? { color: 'Attention' } : {}),
            { type: 'FactSet', facts: all.filter(({ lines }) => lines.length === 1).map(({ label, lines }) => ({ title: label, value: lines[0] })) },
            ...all.filter(({ lines }) => lines.length > 1).flatMap(({ label, lines }) => [block(label, { weight: 'Bolder', spacing: 'Medium' }), block(lines.map((line) => `- ${line}`).join('\n'), { spacing: 'None' })]),
            block(footer(summary), { isSubtle: true, size: 'Small', spacing: 'Medium' }),
          ],
        },
      },
    ],
  };
}

/** The message body for a service. */
export function buildPayload(summary: NotifySummary, format: NotifyFormat): object {
  if (format === 'slack') return slack(summary);
  if (format === 'discord') return discord(summary);
  if (format === 'teams') return teams(summary);
  return { event: 'qrypsol.scan', schemaVersion: 1, ...summary };
}
