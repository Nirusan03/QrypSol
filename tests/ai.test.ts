import { promises as fs } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { detectProvider, enrichFindings, MAX_ENRICHED, type Provider, selectForEnrichment } from '../src/ai/enrich.js';
import { runScan } from '../src/commands/scan.js';
import { scan } from '../src/engine/index.js';
import type { Finding } from '../src/engine/types.js';
import { FIXTURE } from './helpers.js';

interface Received {
  url: string;
  headers: http.IncomingHttpHeaders;
  body: Record<string, unknown>;
}

let server: http.Server;
let received: Received[];
let reply: { status: number; body: unknown };
let findings: Finding[];

beforeEach(async () => {
  received = [];
  reply = { status: 200, body: {} };
  server = http.createServer((request, response) => {
    let raw = '';
    request.on('data', (chunk: Buffer) => (raw += chunk.toString()));
    request.on('end', () => {
      received.push({ url: request.url ?? '', headers: request.headers, body: JSON.parse(raw) as Record<string, unknown> });
      response.writeHead(reply.status, { 'content-type': 'application/json' }).end(JSON.stringify(reply.body));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  vi.stubEnv('ANTHROPIC_BASE_URL', base);
  vi.stubEnv('OPENAI_BASE_URL', `${base}/v1/`);
  for (const name of ['ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'QRYPSOL_ANTHROPIC_MODEL', 'QRYPSOL_OPENAI_MODEL']) vi.stubEnv(name, '');
  findings = (await scan(FIXTURE)).findings;
});

afterEach(async () => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  await new Promise((resolve) => server.close(resolve));
});

const provider = (env: NodeJS.ProcessEnv): Provider => detectProvider(env) as Provider;
const patchesFor = (list: readonly Finding[]): string =>
  JSON.stringify({ patches: list.map((finding) => ({ id: finding.id, explanation: `Fixes ${finding.ruleId}.`, diff: `--- a/${finding.file}\n+++ b/${finding.file}\n@@\n-old\n+new\n` })) });
const anthropicReply = (text: string, stop_reason = 'end_turn'): object => ({
  id: 'msg_1',
  type: 'message',
  role: 'assistant',
  model: 'claude-test',
  content: [{ type: 'thinking', thinking: '', signature: 'x' }, { type: 'text', text }],
  stop_reason,
  usage: { input_tokens: 1, output_tokens: 1 },
});
const openaiReply = (text: string): object => ({ status: 'completed', model: 'gpt-test', output: [{ type: 'reasoning' }, { type: 'message', content: [{ type: 'output_text', text }] }] });

describe('provider detection', () => {
  it('needs a key, prefers Anthropic, and lets the model be overridden', () => {
    expect(detectProvider({})).toBeNull();
    expect(detectProvider({ ANTHROPIC_API_KEY: '  ' })).toBeNull();
    expect(detectProvider({ OPENAI_API_KEY: 'k' })?.name).toBe('openai');
    expect(detectProvider({ ANTHROPIC_API_KEY: 'k', OPENAI_API_KEY: 'k' })?.name).toBe('anthropic');
    expect(detectProvider({ ANTHROPIC_API_KEY: 'k', QRYPSOL_ANTHROPIC_MODEL: 'custom' })?.model).toBe('custom');
  });
});

describe('requests', () => {
  it('sends only the top findings to Anthropic, without any secret', async () => {
    const top = selectForEnrichment(findings);
    expect(top).toHaveLength(MAX_ENRICHED);
    expect(top.every((finding) => finding.severity === 'CRITICAL')).toBe(true);
    reply.body = anthropicReply(patchesFor(top));

    expect(await enrichFindings(findings, provider({ ANTHROPIC_API_KEY: 'test-key' }))).toEqual({ patched: MAX_ENRICHED, model: 'claude-test' });
    expect(findings.filter((finding) => finding.aiPatch)).toHaveLength(MAX_ENRICHED);
    expect(received).toHaveLength(1);
    expect(received[0]?.url).toMatch(/^\/v1\/messages/);
    expect(received[0]?.headers.authorization).toBe('Bearer test-key');
    expect(received[0]?.body).toMatchObject({ fallbacks: 'default', output_config: { format: { type: 'json_schema' } } });
    const sent = JSON.stringify(received[0]?.body);
    expect(sent).toContain('[REDACTED]');
    expect(sent).not.toMatch(/Zk3vQ9xLm2|9aB3cD7eF1|Q7R2T9W4X6|QwxpsJ005/);
  });

  it('sends the same prompt to OpenAI and asks it not to store it', async () => {
    reply.body = openaiReply(patchesFor(selectForEnrichment(findings)));
    expect((await enrichFindings(findings, provider({ OPENAI_API_KEY: 'test-key' }))).patched).toBe(MAX_ENRICHED);
    expect(received[0]?.url).toBe('/v1/responses');
    expect(received[0]?.headers.authorization).toBe('Bearer test-key');
    expect(received[0]?.body).toMatchObject({ store: false, text: { format: { strict: true } } });
  });

  it('sends nothing when no finding is severe enough', async () => {
    const mild = findings.filter((finding) => finding.severity === 'LOW');
    expect((await enrichFindings(mild, provider({ ANTHROPIC_API_KEY: 'k' }))).patched).toBe(0);
    expect(received).toEqual([]);
  });

  it('ignores patches for findings it did not ask about', async () => {
    reply.body = anthropicReply(JSON.stringify({ patches: [{ id: 'made-up', explanation: 'x', diff: 'y' }, { id: 1 }, null] }));
    expect((await enrichFindings(findings, provider({ ANTHROPIC_API_KEY: 'k' }))).patched).toBe(0);
  });
});

describe('failures', () => {
  const anthropic = { ANTHROPIC_API_KEY: 'k' };
  const openai = { OPENAI_API_KEY: 'k' };
  const apiError = { type: 'error', error: { type: 'x', message: 'nope' } };
  it.each([
    ['rejected key', anthropic, 401, apiError, 'ANTHROPIC_API_KEY was rejected'],
    ['unknown model', anthropic, 404, apiError, 'QRYPSOL_ANTHROPIC_MODEL'],
    ['refusal', anthropic, 200, anthropicReply('', 'refusal'), 'declined'],
    ['truncated answer', anthropic, 200, anthropicReply('{"patches":', 'max_tokens'), 'incomplete (max_tokens)'],
    ['invalid JSON', anthropic, 200, anthropicReply('Sure! Here you go'), 'not valid JSON'],
    ['rejected key', openai, 401, {}, 'OPENAI_API_KEY was rejected'],
    ['unknown model', openai, 404, {}, 'QRYPSOL_OPENAI_MODEL'],
    ['quota', openai, 429, {}, 'quota'],
    ['refusal', openai, 200, { status: 'completed', output: [{ type: 'message', content: [{ type: 'refusal' }] }] }, 'declined'],
    ['truncated answer', openai, 200, { status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' } }, 'incomplete (max_output_tokens)'],
  ])('%s (%o) gives a clear message', async (_, env, status, body, message) => {
    reply = { status, body };
    await expect(enrichFindings(findings, provider(env))).rejects.toThrow(message);
  });
});

describe('scan --ai-fix', () => {
  let dir: string;
  let lines: string[];
  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-ai-'));
    lines = [];
    vi.spyOn(console, 'log').mockImplementation((text: string) => void lines.push(text));
    // The spinner reports to stderr.
    vi.spyOn(process.stderr, 'write').mockImplementation((text) => lines.push(String(text)) > 0);
  });
  afterEach(() => fs.rm(dir, { recursive: true, force: true }));
  const plan = (): Promise<string> => fs.readFile(path.join(dir, 'CLAUDE_SECURITY_FIX.md'), 'utf8');

  it('adds the patches to the plan', async () => {
    vi.stubEnv('ANTHROPIC_API_KEY', 'test-key');
    reply.body = anthropicReply(patchesFor(selectForEnrichment(findings)));
    await runScan(FIXTURE, { agent: 'claude', output: dir, aiFix: true });
    expect(await plan()).toContain('```diff\n--- a/');
    expect(await plan()).toContain('claude-test');
  });

  it('skips with a hint when no key is set', async () => {
    await runScan(FIXTURE, { agent: 'claude', output: dir, aiFix: true });
    expect(lines.join('\n')).toContain('export ANTHROPIC_API_KEY=');
    expect(await plan()).not.toContain('```diff');
    expect(received).toEqual([]);
  });

  it('still writes the reports when the provider fails', async () => {
    vi.stubEnv('OPENAI_API_KEY', 'test-key');
    reply = { status: 401, body: {} };
    await runScan(FIXTURE, { agent: 'claude', output: dir, aiFix: true });
    expect(lines.join('\n')).toContain('OPENAI_API_KEY was rejected');
    expect(await plan()).toContain('Priority 1');
  });

  it('never contacts a provider without the flag, even when a key is set', async () => {
    vi.stubEnv('ANTHROPIC_API_KEY', 'test-key');
    await runScan(FIXTURE, { agent: 'claude', output: dir });
    expect(received).toEqual([]);
  });
});
