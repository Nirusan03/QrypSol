import { type ChildProcessWithoutNullStreams, spawn } from 'node:child_process';
import { cpSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Ajv2020 } from 'ajv/dist/2020.js';
import AdmZip from 'adm-zip';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { VERSION } from '../src/version.js';
import { makeCertificate, rsaPair, toPem } from './cert-factory.js';
import { CLI, fake, FIXTURE, TestRepo } from './helpers.js';
import { startTlsServer } from './tls-server.js';

interface Message {
  jsonrpc: '2.0';
  id?: number | string | null;
  method?: string;
  params?: Record<string, unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  result?: any;
  error?: { code: number; message: string; data?: unknown };
}

/** Talks to a real `qrypsol mcp` process, the way an agent does. */
class Client {
  readonly process: ChildProcessWithoutNullStreams;
  readonly messages: Message[] = [];
  stdout = '';
  stderr = '';
  readonly exited: Promise<number | null>;
  private buffer = '';
  private waiting: (() => void)[] = [];
  private nextId = 1;

  constructor(cwd = os.tmpdir()) {
    this.process = spawn(process.execPath, [CLI, 'mcp'], { cwd });
    this.process.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      this.stdout += chunk;
      this.buffer += chunk;
      const lines = this.buffer.split('\n');
      this.buffer = lines.pop() as string;
      // Every line has to be JSON, or a real client would disconnect.
      for (const line of lines) this.messages.push(JSON.parse(line) as Message);
      for (const wake of this.waiting.splice(0)) wake();
    });
    this.process.stderr.setEncoding('utf8').on('data', (chunk: string) => (this.stderr += chunk));
    this.exited = new Promise((resolve) => this.process.once('close', resolve));
  }

  write(text: string): void {
    this.process.stdin.write(text);
  }

  send(message: object): void {
    this.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
  }

  async until(test: (message: Message) => boolean): Promise<Message> {
    for (;;) {
      const found = this.messages.find(test);
      if (found) return found;
      await Promise.race([new Promise<void>((resolve) => this.waiting.push(resolve)), this.exited.then(() => Promise.reject(new Error(`The server exited. ${this.stderr}`)))]);
    }
  }

  async request(method: string, params?: object): Promise<Message> {
    const id = this.nextId++;
    this.send({ id, method, ...(params ? { params } : {}) });
    return this.until((message) => message.id === id);
  }

  async initialize(protocolVersion = '2025-11-25'): Promise<Message> {
    const response = await this.request('initialize', { protocolVersion, capabilities: {}, clientInfo: { name: 'test', version: '1' } });
    this.send({ method: 'notifications/initialized' });
    return response;
  }

  async call(name: string, args: object): Promise<Message> {
    return this.request('tools/call', { name, arguments: args });
  }
}

const META = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {}, 'io.modelcontextprotocol/clientInfo': { name: 'test', version: '1' } };
const NAMES = ['qrypsol_agent_audit', 'qrypsol_apply_fixes', 'qrypsol_audit_certs', 'qrypsol_generate_cbom', 'qrypsol_harden_iac', 'qrypsol_preview_fixes', 'qrypsol_probe_tls', 'qrypsol_scan_history', 'qrypsol_scan_path'];

let client: Client;
let dir: string;
beforeEach(() => {
  client = new Client();
  dir = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'qrypsol-mcp-')));
});
afterEach(async () => {
  client.process.kill();
  await client.exited;
  rmSync(dir, { recursive: true, force: true });
});

describe('handshake', () => {
  it.each(['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'])('accepts a client that speaks %s', async (version) => {
    const { result } = await client.initialize(version);
    expect(result).toMatchObject({ protocolVersion: version, capabilities: { tools: {} }, serverInfo: { name: 'qrypsol', version: VERSION } });
    expect(result.instructions).toContain('qrypsol_scan_path');
    expect((await client.request('ping')).result).toEqual({});
  });

  it('answers an unknown version with the newest one that has a handshake', async () => {
    expect((await client.initialize('1999-01-01')).result.protocolVersion).toBe('2025-11-25');
  });

  it('serves the stateless protocol without a handshake', async () => {
    const { result } = await client.request('server/discover', { _meta: META });
    expect(result).toMatchObject({ resultType: 'complete', capabilities: { tools: {} }, cacheScope: 'public', _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'qrypsol', version: VERSION } } });
    expect(result.supportedVersions).toContain('2026-07-28');
    expect(result.ttlMs).toBeGreaterThanOrEqual(0);
    const list = (await client.request('tools/list', { _meta: META })).result;
    expect(list).toMatchObject({ resultType: 'complete', cacheScope: 'public' });
    expect(list.tools).toHaveLength(NAMES.length);
    const call = (await client.request('tools/call', { _meta: META, name: 'qrypsol_scan_path', arguments: { path: FIXTURE } })).result;
    expect(call.resultType).toBe('complete');
  });

  it('rejects stateless requests with a wrong version or missing fields', async () => {
    const wrong = await client.request('tools/list', { _meta: { ...META, 'io.modelcontextprotocol/protocolVersion': '2099-01-01' } });
    expect(wrong.error).toMatchObject({ code: -32022, data: { supported: expect.arrayContaining(['2026-07-28']) as unknown, requested: '2099-01-01' } });
    const { 'io.modelcontextprotocol/clientCapabilities': _, ...missing } = META;
    expect((await client.request('tools/list', { _meta: missing })).error?.code).toBe(-32602);
    expect((await client.request('server/discover')).error?.code).toBe(-32602);
  });
});

describe('tools/list', () => {
  it('describes every tool with strict schemas', async () => {
    await client.initialize();
    const { tools } = (await client.request('tools/list')).result as { tools: { name: string; title: string; description: string; inputSchema: Record<string, unknown>; outputSchema: object; annotations: object }[] };
    expect(tools.map(({ name }) => name).sort()).toEqual(NAMES);
    const ajv = new Ajv2020({ strict: true, allErrors: true });
    for (const tool of tools) {
      expect(tool.inputSchema).toMatchObject({ type: 'object', additionalProperties: false });
      expect((tool.inputSchema['required'] as string[]).length).toBe(1);
      expect(() => ajv.compile(tool.inputSchema)).not.toThrow();
      expect(() => ajv.compile(tool.outputSchema)).not.toThrow();
      expect(tool.annotations).toMatchObject({ readOnlyHint: tool.name !== 'qrypsol_apply_fixes', destructiveHint: tool.name === 'qrypsol_apply_fixes', openWorldHint: tool.name === 'qrypsol_probe_tls' });
      expect(tool.description.length).toBeGreaterThan(80);
    }
    expect((await client.request('tools/list')).result.tools).toEqual(tools);
  });
});

describe('tools/call', () => {
  /** The result has to match the schema that the tool announces, both as an object and as text. */
  const structured = async (name: string, args: object): Promise<Record<string, unknown>> => {
    const { tools } = (await client.request('tools/list')).result as { tools: { name: string; outputSchema: object }[] };
    const { result, error } = await client.call(name, args);
    expect(error).toBeUndefined();
    expect(result.isError ?? false, JSON.stringify(result.content)).toBe(false);
    expect(JSON.parse(result.content[0].text)).toEqual(result.structuredContent);
    const validate = new Ajv2020({ strict: true, allErrors: true }).compile(tools.find((tool) => tool.name === name)?.outputSchema as object);
    expect(validate(result.structuredContent), JSON.stringify(validate.errors)).toBe(true);
    return result.structuredContent as Record<string, unknown>;
  };

  it('scans a folder and returns grades, counts and findings', async () => {
    const result = (await structured('qrypsol_scan_path', { path: FIXTURE, limit: 5 })) as { grades: unknown; counts: { critical: number; total: number }; findings: { file: string; severity: string; fix: string[] }[]; omitted: number };
    expect(result.grades).toEqual({ security: { score: 0, grade: 'F' }, quantum: { score: 0, grade: 'F' } });
    expect(result.findings).toHaveLength(5);
    expect(result.findings.every(({ severity, fix }) => severity === 'CRITICAL' && fix.length > 0)).toBe(true);
    expect(result.omitted).toBe(result.counts.total - 5);
  });

  it('filters by severity', async () => {
    const result = (await structured('qrypsol_scan_path', { path: FIXTURE, minSeverity: 'critical', limit: 500 })) as { counts: { critical: number }; findings: unknown[]; omitted: number };
    expect(result.findings).toHaveLength(result.counts.critical);
  });

  it('previews fixes as diffs without changing a file or showing a secret', async () => {
    cpSync(FIXTURE, dir, { recursive: true });
    const before = readFileSync(path.join(dir, 'server.ts'), 'utf8');
    interface Group { fixes: { file: string; line: number; ruleId: string; title: string; note: string }[]; diff: string }
    const result = (await structured('qrypsol_preview_fixes', { path: dir })) as unknown as { safe: Group; review: Group; leftAlone: unknown[]; apply: string };
    expect(result.safe.fixes).toContainEqual(expect.objectContaining({ file: 'server.ts', line: 37, ruleId: 'pqc/md5' }));
    expect(result.safe.diff).toMatch(/\n-export const etag = .*'md5'.*\n\+export const etag = .*'sha256'/);
    expect(result.review.fixes.map(({ ruleId }) => ruleId)).toEqual(expect.arrayContaining(['web/cors-wildcard', 'iac/container-root', 'secret/openai-key']));
    expect(result.review.diff).toContain('[REDACTED]');
    expect(JSON.stringify(result)).not.toMatch(/Zk3vQ9xLm2Rt7Yb4|9aB3cD7eF1gH5jK2|f4K9z1Qw8Xr3Tn6V|a8Kd02mZqL4xVt7R|\\u001b/);
    expect(result.apply).toContain('--apply');
    expect(readFileSync(path.join(dir, 'server.ts'), 'utf8')).toBe(before);
    expect(readdirSync(dir)).not.toContain('.qrypsol-backup');
  });

  it('applies safe fixes with a backup, and the others only when asked', async () => {
    cpSync(FIXTURE, dir, { recursive: true });
    interface Applied { applied: { file: string }[]; waitingForReview: number; findings: { before: number; after: number }; backup: string | null; undo: string | null }
    const first = (await structured('qrypsol_apply_fixes', { path: dir })) as unknown as Applied;
    expect(first.applied.length).toBeGreaterThan(4);
    expect(first.waitingForReview).toBeGreaterThan(4);
    expect(first.findings.after).toBeLessThan(first.findings.before);
    expect(first.undo).toContain('--rollback');
    expect(readFileSync(path.join(dir, first.backup as string, 'files/server.ts'), 'utf8')).toContain("digest('md5')");
    const server = readFileSync(path.join(dir, 'server.ts'), 'utf8');
    expect(server).toContain('sha256');
    expect(server).toContain("origin: '*'");
    expect((await structured('qrypsol_apply_fixes', { path: dir, includeReview: true })) as unknown as Applied).toMatchObject({ waitingForReview: 0 });
    expect(readFileSync(path.join(dir, 'server.ts'), 'utf8')).toContain('ALLOWED_ORIGIN');
    expect((await structured('qrypsol_apply_fixes', { path: dir })) as unknown as Applied).toMatchObject({ applied: [], backup: null, undo: null });
    const wrong = await client.call('qrypsol_apply_fixes', { path: dir, includeReview: 'yes' });
    expect(JSON.stringify(wrong)).toMatch(/includeReview.*true or false/);
    expect(JSON.stringify(await client.call('qrypsol_apply_fixes', { path: 'relative' }))).toMatch(/relative path/);
  });

  it('scans a single file and a zip archive', async () => {
    const file = path.join(dir, 'app.py');
    writeFileSync(file, 'import hashlib\nhashlib.md5(b"x")\n');
    const single = await structured('qrypsol_scan_path', { path: file });
    expect(single['findings']).toMatchObject([{ ruleId: 'pqc/md5', file: 'app.py', line: 2 }]);
    const zip = new AdmZip();
    zip.addLocalFile(file);
    zip.writeZip(path.join(dir, 'app.zip'));
    const archive = await structured('qrypsol_scan_path', { path: path.join(dir, 'app.zip') });
    expect(archive['findings']).toMatchObject([{ ruleId: 'pqc/md5', file: 'app.py', line: 2 }]);
  });

  it('never returns a secret', async () => {
    const key = fake('sk_', 'live_', 'a8Kd72mVx91LpQz40TnB');
    writeFileSync(path.join(dir, 'pay.js'), `const key = '${key}';\n`);
    const { findings } = (await structured('qrypsol_scan_path', { path: dir })) as { findings: { code: string }[] };
    expect(findings[0]?.code).toContain('[REDACTED]');
    expect(client.stdout + client.stderr).not.toContain(key);
  });

  it('returns a CycloneDX 1.6 CBOM', async () => {
    const cbom = await structured('qrypsol_generate_cbom', { path: FIXTURE });
    expect(cbom).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6' });
    const components = cbom['components'] as { type: string; name: string }[];
    expect(components).toContainEqual(expect.objectContaining({ type: 'cryptographic-asset', name: 'RSA-1024' }));
    expect(components).toContainEqual(expect.objectContaining({ type: 'library', name: 'node-rsa' }));
  });

  it('checks infrastructure files and returns corrected settings', async () => {
    const result = (await structured('qrypsol_harden_iac', { path: FIXTURE })) as { formats: Record<string, number>; findings: { ruleId: string; example?: string }[] };
    expect(Object.keys(result.formats)).toEqual(['Dockerfile', 'Docker Compose', 'Kubernetes', 'Terraform']);
    expect(result.findings.find(({ ruleId }) => ruleId === 'iac/privileged-container')?.example).toContain('securityContext');
  });

  it('checks agents and MCP servers', async () => {
    const agents = path.join(FIXTURE, '../agent-app');
    const bad = (await structured('qrypsol_agent_audit', { path: path.join(agents, 'vulnerable'), minSeverity: 'critical' })) as { agentFiles: number; counts: { critical: number; total: number }; findings: { ruleId: string; severity: string; fix: string[] }[]; omitted: number };
    expect(bad.agentFiles).toBeGreaterThan(3);
    expect(bad.findings).toHaveLength(bad.counts.critical);
    expect(bad.omitted).toBe(bad.counts.total - bad.counts.critical);
    expect(bad.findings.every(({ ruleId, severity, fix }) => ruleId.startsWith('agent/') && severity === 'CRITICAL' && fix.length > 0)).toBe(true);
    expect(await structured('qrypsol_agent_audit', { path: path.join(agents, 'safe') })).toMatchObject({ counts: { total: 0 }, findings: [] });
  });

  it('lists certificates and keys, and never returns a private key', async () => {
    const keys = rsaPair();
    const privateKey = keys.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    writeFileSync(path.join(dir, 'site.crt'), toPem(makeCertificate({ keys })));
    writeFileSync(path.join(dir, 'site.key'), privateKey);
    const result = (await structured('qrypsol_audit_certs', { path: dir })) as { items: Record<string, unknown>[]; findings: { ruleId: string }[] };
    expect(result.items).toEqual([
      expect.objectContaining({ file: 'site.crt', line: 1, kind: 'certificate', algorithm: 'RSA-2048', expires: expect.stringMatching(/^20\d\d-\d\d-\d\dT/) as unknown, daysLeft: expect.any(Number) as unknown }),
      expect.objectContaining({ file: 'site.key', kind: 'private-key', algorithm: 'RSA-2048', encrypted: false }),
    ]);
    expect(result.findings.map(({ ruleId }) => ruleId)).toContain('cert/quantum-vulnerable');
    expect(client.stdout).not.toContain(privateKey.split('\n')[1]);
    expect(await structured('qrypsol_audit_certs', { path: dir, limit: 1 })).toMatchObject({ omittedItems: 1, items: { length: 1 } });
  });

  it('finds a deleted secret in the history, and never returns it', async () => {
    const key = fake('sk_', 'live_', 'a8Kd72mVx91LpQz40TnB');
    const repo = new TestRepo();
    try {
      repo.commit({ 'pay.js': `const key = '${key}';\n` });
      const commit = repo.git('rev-parse', '--short', 'HEAD').trim();
      repo.commit({ 'pay.js': '1;\n' });
      expect(await structured('qrypsol_scan_history', { path: repo.dir, maxCommits: 10 })).toMatchObject({
        commitsRead: 2,
        counts: { critical: 1, total: 1 },
        findings: [{ ruleId: 'secret/stripe-live-key', commit, file: 'pay.js', line: 1, status: 'deleted', currentFiles: [], code: expect.stringContaining('[REDACTED]') as unknown }],
      });
      expect(client.stdout + client.stderr).not.toContain(key);
      expect(await structured('qrypsol_scan_history', { path: repo.dir, maxCommits: 1 })).toMatchObject({ commitsRead: 1, findings: [] });
      expect((await client.call('qrypsol_scan_history', { path: dir })).result).toMatchObject({ isError: true, content: [{ text: expect.stringMatching(/Git repository/) as unknown }] });
      expect((await client.call('qrypsol_scan_history', { path: repo.dir, maxCommits: 0 })).result).toMatchObject({ isError: true });
    } finally {
      repo.remove();
    }
  });

  it('probes a live server', async () => {
    const server = await startTlsServer();
    try {
      const result = (await structured('qrypsol_probe_tls', { url: server.url })) as { tls: { protocol: string }; checks: { name: string; result: string }[] };
      expect(result.tls.protocol).toBe('TLSv1.3');
      expect(result.checks.map(({ name }) => name)).toEqual(expect.arrayContaining(['TLS version', 'Key exchange', 'Certificate key']));
    } finally {
      server.close();
    }
  });

  it.each([
    ['qrypsol_scan_path', {}, /path/],
    ['qrypsol_scan_path', { path: 5 }, /path/],
    ['qrypsol_scan_path', { path: FIXTURE, extra: 1 }, /extra/],
    ['qrypsol_scan_path', { path: FIXTURE, limit: 1.5 }, /limit/],
    ['qrypsol_scan_path', { path: FIXTURE, minSeverity: 'huge' }, /critical, high, medium, low/],
    ['qrypsol_scan_path', { path: '/no/such/folder' }, /Nothing found/],
    ['qrypsol_scan_path', { path: 'relative/folder' }, /absolute/],
    ['qrypsol_harden_iac', { path: '/no/such/folder' }, /Nothing found/],
    ['qrypsol_probe_tls', { url: 'http://example.com' }, /https/],
    ['qrypsol_probe_tls', { url: 'https://127.0.0.1:1' }, /127\.0\.0\.1/],
  ])('explains a wrong call of %s with %o to the model', async (name, args, message) => {
    const { result } = await client.call(name, args);
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toMatch(message);
    expect(result.structuredContent).toBeUndefined();
  });

  it('reports progress when the client asks for it', async () => {
    for (let i = 0; i < 400; i++) writeFileSync(path.join(dir, `f${i}.js`), `const a${i} = createHash('md5');\n`.repeat(200));
    const { result } = await client.request('tools/call', { name: 'qrypsol_scan_path', arguments: { path: dir, limit: 1 }, _meta: { progressToken: 'p1' } });
    expect(result.counts ?? result.structuredContent.counts.total).toBeGreaterThan(0);
    const progress = client.messages.filter(({ method }) => method === 'notifications/progress').map(({ params }) => params as { progressToken: string; progress: number });
    expect(progress.length).toBeGreaterThan(0);
    expect(progress.every(({ progressToken }) => progressToken === 'p1')).toBe(true);
    expect(progress.map(({ progress: value }) => value)).toEqual([...new Set(progress.map(({ progress: value }) => value))].sort((a, b) => a - b));
  });

  it('stops a cancelled call and says nothing more about it', async () => {
    for (let i = 0; i < 600; i++) writeFileSync(path.join(dir, `f${i}.js`), `const a${i} = createHash('md5');\n`.repeat(300));
    client.send({ id: 'slow', method: 'tools/call', params: { name: 'qrypsol_scan_path', arguments: { path: dir }, _meta: { progressToken: 1 } } });
    await client.until(({ method }) => method === 'notifications/progress');
    client.send({ method: 'notifications/cancelled', params: { requestId: 'slow' } });
    expect((await client.request('ping')).result).toEqual({});
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(client.messages.some(({ id }) => id === 'slow')).toBe(false);
  });
});

describe('the wire', () => {
  it('answers a request that is sent without a handshake, and one that arrives in pieces', async () => {
    client.write('{"jsonrpc":"2.0","id":"a","meth');
    await new Promise((resolve) => setTimeout(resolve, 30));
    client.write('od":"tools/list"}\r\n\n{"jsonrpc":"2.0","id":"b","method":"ping"}\n');
    expect((await client.until(({ id }) => id === 'a')).result.tools).toHaveLength(NAMES.length);
    expect((await client.until(({ id }) => id === 'b')).result).toEqual({});
  });

  it('treats unusual line separators inside a string as text', async () => {
    client.write(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"qrypsol_scan_path","arguments":{"path":"/no\u2028such"}}}\n`);
    expect((await client.until(({ id }) => id === 1)).result.content[0].text).toContain('Nothing found');
  });

  it('answers protocol mistakes with the right codes and keeps running', async () => {
    client.write('this is not json\n');
    expect(await client.until(({ id }) => id === null)).toMatchObject({ error: { code: -32700 } });
    client.write('{"jsonrpc":"1.0","id":7}\n');
    expect(await client.until(({ id }) => id === 7)).toMatchObject({ error: { code: -32600 } });
    expect((await client.request('resources/list')).error?.code).toBe(-32601);
    expect((await client.request('tools/call', { name: 'nope' })).error).toMatchObject({ code: -32602, message: 'Unknown tool: nope' });
    // Unknown notifications and stray responses have no answer.
    client.send({ method: 'notifications/whatever' });
    client.send({ id: 99, result: {} });
    expect((await client.request('ping')).result).toEqual({});
    expect(client.messages.some(({ id }) => id === 99)).toBe(false);
  });

  it('answers a batch, which one older version allows', async () => {
    client.write('[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"ping"}]\n');
    const batch = (await client.until((message) => Array.isArray(message))) as unknown as Message[];
    expect(batch.map(({ id }) => id)).toEqual([1, 2]);
  });

  it('finishes open calls and exits when the client closes the input', async () => {
    client.send({ id: 1, method: 'tools/call', params: { name: 'qrypsol_scan_path', arguments: { path: FIXTURE } } });
    client.process.stdin.end();
    expect(await client.exited).toBe(0);
    expect(client.messages.map(({ id }) => id)).toEqual([1]);
  });
});
