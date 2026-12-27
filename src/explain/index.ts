import { ruleMeta, type RuleId } from '../engine/rules/catalog.js';
import { type Basic, BASICS } from './basics.js';
import { type Topic, TOPICS } from './topics.js';

export { type Basic, BASICS } from './basics.js';
export { type Example, TOPIC_GROUPS, type Topic, type TopicGroup, TOPICS, URGENCY, type Urgency } from './topics.js';

const BY_RULE = new Map<string, Topic>(TOPICS.flatMap((topic) => topic.rules.map((rule) => [rule, topic] as const)));

/** The explanation behind a finding. */
export const topicFor = (ruleId: string): Topic | undefined => BY_RULE.get(ruleId);

export interface Match {
  topic?: Topic;
  /** Set when one rule was asked for, so the answer can name its exact steps. */
  rule?: RuleId;
  basic?: Basic;
}

/** The rule that the words name, such as `md5`, or the only one there is. */
function ruleFor({ rules }: Topic, words: readonly string[]): RuleId | undefined {
  if (rules.length === 1) return rules[0];
  const named = rules.filter((rule) => words.every((word) => normalize(rule).split(' ').includes(word)));
  return named.length === 1 ? named[0] : undefined;
}

const withRule = (topic: Topic, words: readonly string[]): Match => {
  const rule = ruleFor(topic, words);
  return { topic, ...(rule ? { rule } : {}) };
};

const normalize = (text: string): string => text.toLowerCase().replace(/[^a-z0-9.]+/g, ' ').trim();

/** How well one text answers the question. 0 means not at all. */
function rate(words: readonly string[], fields: readonly (readonly [text: string, points: number])[]): number {
  let total = 0;
  for (const word of words) {
    const best = Math.max(0, ...fields.map(([text, points]) => (` ${normalize(text)} `.includes(` ${word} `) ? points : word.length > 2 && normalize(text).includes(word) ? points / 2 : 0)));
    if (best === 0) return 0;
    total += best;
  }
  return total;
}

/** Finds explanations by rule, by name or by any word. The best match comes first. */
export function findExplanations(query: string): Match[] {
  const exact = query.trim().toLowerCase();
  const topic = BY_RULE.get(exact);
  if (topic) return [{ topic, rule: exact as RuleId }];
  const named: Match[] = [...TOPICS.filter(({ id }) => id === exact).map((found) => withRule(found, [])), ...BASICS.filter(({ id }) => id === exact).map((basic): Match => ({ basic }))];
  if (named.length > 0) return named;

  const words = normalize(query).split(' ').filter(Boolean);
  if (words.length === 0) return [];
  const rated: { match: Match; points: number }[] = [
    ...TOPICS.map((found) => ({
      match: withRule(found, words),
      points: rate(words, [[found.title, 8], [found.id, 8], [found.rules.join(' '), 6], [found.rules.map((rule) => ruleMeta(rule).title).join(' '), 5], [`${found.what} ${found.seen} ${found.harm}`, 2]]),
    })),
    ...BASICS.map((basic) => ({ match: { basic }, points: rate(words, [[basic.title, 8], [basic.id, 8], [basic.text.join(' '), 2]]) })),
  ];
  return rated
    .filter(({ points }) => points > 0)
    .sort((a, b) => b.points - a.points)
    .map(({ match }) => match);
}
