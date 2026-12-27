import { promises as fs } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { runScan, type ScanCommandOptions } from '../src/commands/scan.js';
import { FRAMEWORK_IDS } from '../src/compliance/frameworks.js';
import { assess } from '../src/compliance/posture.js';
import { scan, type ScanRun } from '../src/engine/index.js';
import { RULES } from '../src/engine/rules/catalog.js';
import { resolveNotification } from '../src/notify/options.js';
import { buildPayload, NOTIFY_FORMATS, type NotifyFormat } from '../src/notify/payload.js';
import { sendNotification } from '../src/notify/send.js';
import { type NotifySummary, summarize } from '../src/notify/summary.js';
import { FIXTURE } from './helpers.js';

const SECRETS = ['Zk3vQ9xLm2Rt7Yb4', '9aB3cD7eF1gH5jK2', 'Q7R2T9W4X6Y1Z8B3', 'f4K9z1Qw8Xr3Tn6V', 'a8Kd02mZqL4xVt7R', '9f8e7d6c5b4a3928', 'QwxpsJ005CzJrCER', 'q7Rk2vXp9LmTz4Wc', 'Vb7nQ2xKd9'];

interface Received {
  method: string;
  path: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

let run: ScanRun;
let summary: NotifySummary;
beforeAll(async () => {
  run = await scan(FIXTURE, { infrastructure: true });
  summary = summarize(run, assess(run, FRAMEWORK_IDS), { threshold: 'HIGH', failed: true }, {});
});

let server: http.Server;
let received: Received[];
let answer: (request: Received) => { status: number; headers?: Record<string, string>; body?: string };
let base: string;
beforeEach(async () => {
  received = [];
  answer = () => ({ status: 200, body: 'ok' });
  server = http.createServer((request, response) => {
    let body = '';
    request.on('data', (chunk: Buffer) => (body += chunk.toString()));
    request.on('end', () => {
      const entry = { method: request.method ?? '', path: request.url ?? '', headers: request.headers, body };
      received.push(entry);
      const { status, headers, body: text } = answer(entry);
      response.writeHead(status, headers).end(text);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
});

describe('summary', () => {
  it('holds grades, counts, controls and rule IDs', () => {
    expect(summary).toMatchObject({ project: 'vulnerable-app', filesScanned: 23, scores: run.scores, gate: { threshold: 'HIGH', failed: true } });
    expect(summary.counts).toEqual({ CRITICAL: 16, HIGH: 63, MEDIUM: 34, LOW: 6 });
    expect(summary.compliance.map(({ framework }) => framework)).toEqual([...FRAMEWORK_IDS]);
    expect(summary.topRules).toHaveLength(5);
    for (const { ruleId, count } of summary.topRules) {
      expect(Object.keys(RULES)).toContain(ruleId);
      expect(count).toBeGreaterThan(0);
    }
  });

  it('names the repository in CI', () => {
    const repo = (env: NodeJS.ProcessEnv): string | undefined => summarize(run, assess(run, ['soc2']), { failed: false }, env).repository;
    expect(repo({ GITHUB_REPOSITORY: 'acme/shop' })).toBe('acme/shop');
    expect(repo({ CI_PROJECT_PATH: 'acme/group/shop' })).toBe('acme/group/shop');
    expect(repo({})).toBeUndefined();
  });
});

describe('payloads', () => {
  const text = (format: NotifyFormat): string => JSON.stringify(buildPayload(summary, format));

  it.each(NOTIFY_FORMATS)('%s shows everything a team needs', (format) => {
    const payload = text(format);
    for (const part of ['vulnerable-app', 'F', '16', '63', '34', 'SOC 2', summary.topRules[0]?.ruleId as string]) expect(payload).toContain(part);
  });

  it.each(NOTIFY_FORMATS)('%s contains no secret, no code, no file name and no path', (format) => {
    const payload = text(format);
    for (const secret of SECRETS) expect(payload).not.toContain(secret);
    const everything = [...run.findings, ...(run.infrastructure?.findings ?? [])];
    for (const { file, snippet, subject } of everything) {
      expect(payload).not.toContain(file);
      for (const line of snippet.lines) if (line.trim().length > 12) expect(payload).not.toContain(JSON.stringify(line.trim()).slice(1, -1));
      if (subject && subject.length > 5) expect(payload).not.toContain(subject);
    }
    expect(payload).not.toContain(os.homedir());
    expect(payload).not.toContain('REDACTED');
  });

  it('follows the rules of Slack Block Kit', () => {
    const payload = buildPayload(summary, 'slack') as { text: string; blocks: { type: string; text?: { type: string; text: string }; fields?: { type: string; text: string }[]; elements?: { type: string }[] }[] };
    expect(payload.text).toContain('vulnerable-app');
    expect(payload.blocks[0]).toMatchObject({ type: 'header', text: { type: 'plain_text' } });
    expect(payload.blocks.length).toBeLessThanOrEqual(50);
    for (const block of payload.blocks) {
      expect(['header', 'section', 'context', 'divider']).toContain(block.type);
      if (block.type === 'header') expect(block.text?.text.length).toBeLessThanOrEqual(150);
      if (block.type === 'section') {
        expect(Boolean(block.text) || Boolean(block.fields)).toBe(true);
        expect(block.text?.text.length ?? 0).toBeLessThanOrEqual(3000);
        expect(block.fields?.length ?? 0).toBeLessThanOrEqual(10);
        for (const field of block.fields ?? []) expect(field).toMatchObject({ type: 'mrkdwn', text: expect.stringMatching(/^[\s\S]{1,2000}$/) as unknown });
      }
    }
  });

  it('follows the rules of Discord embeds', () => {
    const payload = buildPayload(summary, 'discord') as { allowed_mentions: unknown; embeds: { title: string; color: number; timestamp: string; fields: { name: string; value: string; inline: boolean }[]; footer: { text: string } }[] };
    expect(payload.allowed_mentions).toEqual({ parse: [] });
    const [embed] = payload.embeds;
    expect(embed?.title.length).toBeLessThanOrEqual(256);
    expect(embed?.color).toBeGreaterThan(0);
    expect(embed?.color).toBeLessThanOrEqual(0xffffff);
    expect(embed?.timestamp).toBe(run.scannedAt);
    expect(embed?.fields.length).toBeLessThanOrEqual(25);
    for (const { name, value } of embed?.fields ?? []) {
      expect(name.length).toBeGreaterThan(0);
      expect(value.length).toBeGreaterThan(0);
      expect(value.length).toBeLessThanOrEqual(1024);
    }
  });

  it('sends Teams an adaptive card', () => {
    expect(buildPayload(summary, 'teams')).toMatchObject({ type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', content: { type: 'AdaptiveCard', version: '1.4' } }] });
  });

  it('gives other tools plain fields with a version', () => {
    expect(buildPayload(summary, 'generic')).toMatchObject({ event: 'qrypsol.scan', schemaVersion: 1, project: 'vulnerable-app', counts: { CRITICAL: 16 } });
  });

  it('cannot be used to ping people or to forge links', () => {
    const evil = { ...summary, project: '<!channel> @everyone <https://evil.example|click> `x` **b** [a](https://evil.example)', repository: '<@U123>/x' };
    const slack = JSON.stringify(buildPayload(evil, 'slack'));
    expect(slack).not.toMatch(/<!channel>|<https:|<@U123>/);
    expect(slack).toContain('&lt;!channel&gt;');
    const discord = JSON.stringify(buildPayload(evil, 'discord'));
    expect(discord).not.toContain('[a](https://evil.example)');
    expect(discord).toContain('"parse":[]');
    expect(JSON.stringify(buildPayload(evil, 'teams'))).not.toContain('[a](https://evil.example)');
  });

  it('stays within limits for a very long name', () => {
    const long = { ...summary, project: 'x'.repeat(5000) };
    expect((buildPayload(long, 'slack') as { blocks: { text: { text: string } }[] }).blocks[0]?.text.text.length).toBeLessThanOrEqual(150);
    expect((buildPayload(long, 'discord') as { embeds: { title: string }[] }).embeds[0]?.title.length).toBeLessThanOrEqual(256);
  });
});

describe('settings', () => {
  const url = 'https://hooks.slack.com/services/T000/B000/abcdef';
  it('sends nothing unless a flag asks for it, even when the variable is set', () => {
    expect(resolveNotification({}, { QRYPSOL_WEBHOOK_URL: url })).toBeUndefined();
    expect(resolveNotification({ notify: 'slack' }, { QRYPSOL_WEBHOOK_URL: url })).toEqual({ url, format: 'slack', on: 'always' });
    expect(resolveNotification({ webhookUrl: url }, {})).toEqual({ url, format: 'slack', on: 'always' });
  });

  it('recognises the service by its address, and lets the flag win', () => {
    const format = (address: string, notifyFormat?: NotifyFormat): string | undefined => resolveNotification({ webhookUrl: address, ...(notifyFormat ? { notifyFormat } : {}) }, {})?.format;
    expect(format('https://discord.com/api/webhooks/1/abc')).toBe('discord');
    expect(format('https://acme.webhook.office.com/webhookb2/x')).toBe('teams');
    expect(format('https://prod-1.westeurope.logic.azure.com/workflows/x')).toBe('teams');
    expect(format('https://ci.acme.example/hook')).toBe('generic');
    expect(format('https://ci.acme.example/hook', 'discord')).toBe('discord');
    expect(format('https://hooks.slack.com.evil.example/x')).toBe('generic');
  });

  it.each([
    [{ notify: 'slack' as const }, {}, /QRYPSOL_WEBHOOK_URL/],
    [{ webhookUrl: 'not a url T0SECRET' }, {}, /not a valid address/],
    [{ webhookUrl: 'http://hooks.example.com/T0SECRET' }, {}, /https/],
    [{ webhookUrl: 'https://user:T0SECRET@hooks.example.com/' }, {}, /user name or password/],
    [{ webhookUrl: 'file:///etc/T0SECRET' }, {}, /https/],
    [{ notify: 'slack' as const, notifyFormat: 'discord' as const, webhookUrl: url }, {}, /--notify and --notify-format/],
    [{ webhookUrl: url, notifyOn: 'fail' as const }, {}, /--fail-on/],
  ])('explains wrong settings without showing the address: %o', (options, env, message) => {
    const attempt = (): unknown => resolveNotification(options, env);
    expect(attempt).toThrow(message);
    try {
      attempt();
    } catch (error) {
      expect(String(error)).not.toContain('T0SECRET');
    }
  });

  it('accepts a local address without TLS, for tests and proxies', () => {
    expect(resolveNotification({ webhookUrl: 'http://localhost:9/x' }, {})?.format).toBe('generic');
  });
});

describe('sending', () => {
  it('posts JSON', async () => {
    await sendNotification(`${base}/hook`, { hello: 'world' });
    expect(received).toHaveLength(1);
    expect(received[0]).toMatchObject({ method: 'POST', path: '/hook', body: '{"hello":"world"}' });
    expect(received[0]?.headers['content-type']).toBe('application/json');
    expect(received[0]?.headers['user-agent']).toMatch(/^qrypsol\/\d/);
  });

  it('tries once more when the service is busy', async () => {
    answer = () => (received.length === 1 ? { status: 429, headers: { 'retry-after': '0' } } : { status: 204 });
    await sendNotification(`${base}/hook`, {});
    expect(received).toHaveLength(2);
  });

  it('reports a refusal without the address or its token', async () => {
    answer = () => ({ status: 404, body: 'no_service' });
    const error = await sendNotification(`${base}/services/T0SECRET`, {}).catch((reason: Error) => reason);
    expect(String(error)).toMatch(/127\.0\.0\.1.*404.*no_service/);
    expect(String(error)).not.toContain('T0SECRET');
    expect(received).toHaveLength(1);
  });

  it('does not follow redirects, which could carry the message elsewhere', async () => {
    answer = ({ path: where }) => (where === '/hook' ? { status: 307, headers: { location: `${base}/elsewhere` } } : { status: 200 });
    await expect(sendNotification(`${base}/hook`, {})).rejects.toThrow(/redirect/);
    expect(received.map((request) => request.path)).toEqual(['/hook']);
  });

  it('reports a server that cannot be reached, and one that never answers', async () => {
    const error = await sendNotification('http://127.0.0.1:1/T0SECRET', {}).catch((reason: Error) => reason);
    expect(String(error)).toMatch(/could not be reached/);
    expect(String(error)).not.toContain('T0SECRET');
    const silent = http.createServer(() => undefined);
    await new Promise<void>((resolve) => silent.listen(0, '127.0.0.1', resolve));
    await expect(sendNotification(`http://127.0.0.1:${(silent.address() as AddressInfo).port}/`, {}, { timeout: 150 })).rejects.toThrow(/did not answer/);
    silent.closeAllConnections();
    silent.close();
  });
});

describe('scan --notify', () => {
  let dir: string;
  let output: string[];
  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-notify-'));
    output = [];
    vi.spyOn(console, 'log').mockImplementation((...args) => void output.push(args.join(' ')));
  });
  afterEach(() => fs.rm(dir, { recursive: true, force: true }));
  const start = (options: Partial<ScanCommandOptions> = {}): ReturnType<typeof runScan> => runScan(FIXTURE, { agent: 'claude', output: dir, ...options });

  it.each(NOTIFY_FORMATS)('sends %s a message without secrets or code', async (notify) => {
    await start({ notify, webhookUrl: `${base}/services/T0SECRET` });
    expect(received).toHaveLength(1);
    const { body } = received[0] as Received;
    expect(JSON.parse(body)).toBeTruthy();
    expect(body).toContain('vulnerable-app');
    for (const secret of SECRETS) expect(body).not.toContain(secret);
    for (const { file, snippet } of run.findings) {
      expect(body).not.toContain(file);
      const line = (snippet.lines[snippet.highlight - snippet.startLine] ?? '').trim();
      if (line.length > 12) expect(body).not.toContain(JSON.stringify(line).slice(1, -1));
    }
    const text = output.join('\n');
    expect(text).toMatch(/Sent a summary to 127\.0\.0\.1/);
    // The address is a password for the channel.
    expect(text).not.toContain('T0SECRET');
    for (const name of await fs.readdir(dir)) expect(await fs.readFile(path.join(dir, name), 'utf8')).not.toContain('T0SECRET');
  });

  it('stays quiet with --notify-on fail until the gate fails', async () => {
    const clean = path.join(dir, 'clean');
    await fs.mkdir(clean);
    await fs.writeFile(path.join(clean, 'a.js'), 'export const a = 1;\n');
    const options = { agent: 'claude' as const, output: dir, webhookUrl: `${base}/x`, notifyOn: 'fail' as const, failOn: 'HIGH' as const };
    await runScan(clean, options);
    expect(received).toHaveLength(0);
    const { failed } = await runScan(FIXTURE, options);
    expect(failed).toBe(true);
    expect(received).toHaveLength(1);
    expect(received[0]?.body).toMatch(/failed/i);
  });

  it('does not lose the result of the scan when the message cannot be sent', async () => {
    answer = () => ({ status: 500 });
    const { failed } = await start({ webhookUrl: `${base}/x`, notify: 'slack', failOn: 'CRITICAL' });
    expect(failed).toBe(true);
    expect(output.join('\n')).toMatch(/No message was sent.*HTTP 500/);
    expect(await fs.readdir(dir)).toContain('qrypsol-report.html');
  });

  it('makes no request without the flags', async () => {
    vi.stubEnv('QRYPSOL_WEBHOOK_URL', `${base}/x`);
    await start();
    expect(received).toHaveLength(0);
  });
});
