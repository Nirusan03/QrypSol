import { spawnSync } from 'node:child_process';
import { stripVTControlCharacters } from 'node:util';
import { describe, expect, it } from 'vitest';
import { auditAgentFile, finishAgentFile } from '../src/engine/agent/index.js';
import { auditDependencies } from '../src/engine/deps/audit.js';
import { auditFiles } from '../src/engine/iac/index.js';
import { scanFile } from '../src/engine/index.js';
import { RULES } from '../src/engine/rules/catalog.js';
import { renderExplanation, renderTopicList } from '../src/reporters/explain.js';
import { BASICS, type Example, findExplanations, topicFor, TOPICS } from '../src/explain/index.js';
import { CLI } from './helpers.js';

/** Fills in the random part of a key, which the texts leave out. */
const RANDOM = 'a8Kd72mVx91LpQz40TnBc5Yw3JhR6uGe2ZsXfNq7';
const fill = ({ file, code }: Example): { path: string; content: string } => ({ path: file, content: `${code.replace(/•+/g, (dots) => RANDOM.repeat(2).slice(0, dots.length))}\n` });
const rulesIn = (example: Example): string[] => {
  const file = fill(example);
  const agent = auditAgentFile(file);
  return [...(agent && agent !== 'broken' ? finishAgentFile(agent.report, new Set()).findings : []), ...scanFile(file).findings, ...auditFiles([file]).findings, ...auditDependencies([file]).flatMap(({ findings }) => findings)].map(({ ruleId }) => ruleId);
};

describe('topics', () => {
  it('explain every rule exactly once', () => {
    expect(TOPICS.flatMap(({ rules }) => rules).sort()).toEqual(Object.keys(RULES).sort());
  });

  it.each(TOPICS.map((topic) => [topic.id, topic] as const))('%s has a bad example that QrypSol finds and a good one that it accepts', (_, topic) => {
    // The rules for certificates read real files, and tests/certs.test.ts makes some. Their examples are commands.
    if (topic.group !== 'certificates') expect(rulesIn(topic.bad).filter((rule) => (topic.rules as readonly string[]).includes(rule))).not.toEqual([]);
    expect(rulesIn(topic.good)).toEqual([]);
  });

  it('are short enough to read, and never show a real-looking key', () => {
    for (const topic of TOPICS) {
      for (const text of [topic.what, topic.like, topic.seen, topic.harm, topic.timing]) {
        expect(text.length, topic.id).toBeLessThan(420);
        expect(text, topic.id).toMatch(/[.?!]$/);
        for (const sentence of text.split(/(?<=[.?!]) /)) expect(sentence.split(' ').length, sentence).toBeLessThanOrEqual(34);
      }
      for (const { code } of [topic.bad, topic.good]) for (const line of code.split('\n')) expect(line.length, line).toBeLessThanOrEqual(130);
    }
  });

  it('have names that can be typed and linked to', () => {
    const ids = [...TOPICS, ...BASICS].map(({ id }) => id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[a-z]+(-[a-z0-9]+)*$/);
  });
});

describe('search', () => {
  const first = (query: string): string | undefined => {
    const [match] = findExplanations(query);
    return match?.topic?.id ?? match?.basic?.id;
  };

  it.each([
    ['pqc/md5', 'old-hashes'],
    ['PQC/MD5', 'old-hashes'],
    ['md5', 'old-hashes'],
    ['sha-1', 'old-hashes'],
    ['jwt', 'login-tokens'],
    ['stripe', 'leaked-key'],
    ['password', 'config-secret'],
    ['cors', 'cors'],
    ['docker socket', 'container-powers'],
    ['tls 1.2', 'tls-12'],
    ['x25519', 'key-agreement'],
    ['quantum', 'quantum'],
    ['2035', 'deadlines'],
    ['ml-kem', 'new-algorithms'],
    ['cbom', 'cbom'],
    ['grades', 'grades'],
  ])('answers %s with %s', (query, id) => expect(first(query)).toBe(id));

  it('keeps the rule that was asked for', () => {
    expect(findExplanations('pqc/sha1')).toEqual([{ topic: topicFor('pqc/sha1'), rule: 'pqc/sha1' }]);
  });

  it('picks the rule when one word names it, and the only rule of a topic', () => {
    expect(findExplanations('md5')[0]?.rule).toBe('pqc/md5');
    expect(findExplanations('eval')[0]?.rule).toBe('web/eval');
    expect(findExplanations('leaked-key')[0]?.rule).toBeUndefined();
  });

  it('finds nothing for nonsense', () => {
    for (const query of ['', '   ', 'xyzzy', '((((']) expect(findExplanations(query)).toEqual([]);
  });
});

describe('qrypsol explain', () => {
  const plain = (text: string): string => stripVTControlCharacters(text);
  const run = (...args: string[]): { status: number | null; stdout: string; stderr: string } =>
    spawnSync(process.execPath, [CLI, 'explain', ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1', FORCE_COLOR: undefined } });

  it('says what it is, why it is shown, what can happen, when and how to fix it, with both examples', () => {
    const text = plain(renderExplanation(findExplanations('pqc/md5'), 90));
    for (const part of ['What it is', 'Why QrypSol shows it', 'What can happen', 'When to fix it', 'Fix it this week', 'How to fix it', "createHash('md5')", "createHash('sha256')", 'pqc/md5']) expect(text).toContain(part);
    for (const step of RULES['pqc/md5'].fix) expect(text.replace(/\s+/g, ' ')).toContain(step);
  });

  it('fits in every terminal, except for lines of code', () => {
    for (const columns of [60, 100]) {
      for (const query of ['pqc/md5', 'leaked-key', 'quantum', 'iac/container-root']) {
        const { topic } = findExplanations(query)[0] ?? {};
        const code = topic ? [topic.bad.code, topic.good.code].join('\n').split('\n').map((line) => line.trim()) : [];
        for (const line of plain(renderExplanation(findExplanations(query), columns)).split('\n')) if (!code.includes(line.trim())) expect(line.length, line).toBeLessThanOrEqual(columns);
      }
    }
  });

  it('lists everything it can explain', () => {
    const text = plain(renderTopicList(100));
    for (const { id, title } of [...TOPICS, ...BASICS]) {
      expect(text).toContain(id);
      expect(text).toContain(title);
    }
  });

  it('works as a command, with several words and without any', () => {
    expect(run().stdout).toContain('leaked-key');
    expect(run('docker', 'socket').stdout).toContain('A container has power over its host');
    const unknown = run('xyzzy');
    expect(unknown.status).toBe(1);
    expect(unknown.stderr).toMatch(/nothing about xyzzy[\s\S]*qrypsol explain/);
  });
});

describe('qrypsol without arguments', () => {
  it('welcomes a new user with commands that exist', () => {
    const { status, stdout } = spawnSync(process.execPath, [CLI], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1', FORCE_COLOR: undefined } });
    expect(status).toBe(0);
    for (const text of ['Start here', 'qrypsol scan .', 'qrypsol explain', 'qrypsol --help']) expect(stdout).toContain(text);
    const help = spawnSync(process.execPath, [CLI, '--help'], { encoding: 'utf8' }).stdout;
    for (const [, name = ''] of stdout.matchAll(/qrypsol ([a-z]+)/g)) expect(help).toMatch(new RegExp(`^  ${name}\\b`, 'm'));
  });
});
