import chalk from 'chalk';
import { ruleMeta } from '../engine/rules/catalog.js';
import { type Basic, BASICS, type Example, type Match, TOPIC_GROUPS, type Topic, type TopicGroup, TOPICS, URGENCY } from '../explain/index.js';
import { bullet, color, command, heading, severityTag, symbols, textWidth, wrapText } from '../ui/terminal.js';

const MAX_OTHERS = 4;

const section = (title: string, text: string, width: number): string[] => [heading(title), `  ${wrapText(text, width - 2, '  ')}`, ''];

function codeBlock(label: string, { file, code }: Example, paint: (text: string) => string): string[] {
  return [`  ${paint(label)}  ${chalk.dim(file)}`, ...code.split('\n').map((line) => `    ${line}`.trimEnd()), ''];
}

function topicText(topic: Topic, ruleId: Match['rule'], width: number): string[] {
  const out = [chalk.bold(topic.title), chalk.dim(TOPIC_GROUPS[topic.group]), ''];
  if (ruleId) out.push(`${severityTag(ruleMeta(ruleId).severity)}  ${ruleMeta(ruleId).title}  ${chalk.dim(ruleId)}`, '');
  out.push(...section('What it is', topic.what, width), ...section('Think of it like this', topic.like, width), ...section('Why QrypSol shows it', topic.seen, width), ...section('What can happen', topic.harm, width));
  out.push(heading('When to fix it'), `  ${chalk.bold(URGENCY[topic.urgency])}`, `  ${wrapText(topic.timing, width - 2, '  ')}`, '');

  if (ruleId) {
    const { fix, replacement } = ruleMeta(ruleId);
    out.push(heading('How to fix it'), ...fix.map((step, index) => bullet(String(index + 1), step, width)));
    if (replacement) out.push(bullet(symbols.arrow, `Move to ${replacement}`, width));
  } else {
    out.push(heading('How to fix it', 'the exact steps for each case'), ...topic.rules.map((rule) => `  ${command(`explain ${rule}`)}`));
  }
  out.push('', heading('Example'), ...codeBlock('Before', topic.bad, color.critical), ...codeBlock('After', topic.good, color.good));
  if (topic.fine) out.push(...section('When you can leave it', topic.fine, width));
  return out;
}

const basicText = ({ title, text }: Basic, width: number): string[] => [chalk.bold(title), '', ...text.flatMap((part) => [wrapText(part, width), ''])];

const nameOf = ({ topic, basic }: Match): { id: string; title: string } => (topic ?? basic) as Topic | Basic;

/** The best match in full, then the names of the others. */
export function renderExplanation([first, ...others]: readonly Match[], columns?: number): string {
  const width = textWidth(columns);
  if (!first) return '';
  const out = first.topic ? topicText(first.topic, first.rule, width) : basicText(first.basic as Basic, width);
  if (others.length > 0) out.push(heading('Related'), ...nameList(others.slice(0, MAX_OTHERS).map(nameOf), width));
  return out.join('\n').trimEnd();
}

const NAME_WIDTH = Math.max(...[...TOPICS, ...BASICS].map(({ id }) => id.length));
const nameList = (entries: readonly { id: string; title: string }[], width: number): string[] =>
  entries.map(({ id, title }) => `  ${color.brand(id.padEnd(NAME_WIDTH))}  ${wrapText(title, width - NAME_WIDTH - 4, ' '.repeat(NAME_WIDTH + 4))}`);

export function renderTopicList(columns?: number): string {
  const width = textWidth(columns);
  const groups = (Object.keys(TOPIC_GROUPS) as TopicGroup[]).flatMap((group) => [heading(TOPIC_GROUPS[group]), ...nameList(TOPICS.filter((topic) => topic.group === group), width), '']);
  return [
    wrapText(`Every finding in plain words: what it is, why it matters and how to fix it. Type a name from this list, a rule from a report, or any word.`, width),
    '',
    `  ${chalk.bold(command('explain leaked-key'))}`,
    `  ${chalk.bold(command('explain pqc/md5'))}`,
    '',
    heading('Good to know first'),
    ...nameList(BASICS, width),
    '',
    ...groups,
  ]
    .join('\n')
    .trimEnd();
}
