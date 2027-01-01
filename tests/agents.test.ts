import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { stripVTControlCharacters } from 'node:util';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runAgentAudit } from '../src/commands/agent-audit.js';
import { auditAgentFile, auditAgents, finishAgentFile } from '../src/engine/agent/index.js';
import { AGENT_RULES } from '../src/engine/rules/agent-catalog.js';
import { renderAgents } from '../src/reporters/agents.js';
import { fake } from './helpers.js';

const APP = fileURLToPath(new URL('../test-fixtures/agent-app', import.meta.url));
const TOKEN = fake('q7Rk2vXp9LmTz4', 'Wc8NbYd3Hs');

const TS = `import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { exec, execFile, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import pg from 'pg';
import Anthropic from '@anthropic-ai/sdk';
const server = new McpServer({ name: 'x', version: '1' });
const db = new pg.Pool();
const client = new Anthropic();
`;
const PY = `import os, re, subprocess, sqlite3
from mcp.server.fastmcp import FastMCP
from anthropic import Anthropic
mcp = FastMCP('x')
client = Anthropic()
`;
const lines = (text: string): number => text.split('\n').length - 1;

/** `rule@line` for the code after the imports. A severity stands behind it when it is not the usual one. */
function found(name: string, code: string, header = name.endsWith('.py') ? PY : name.endsWith('.ts') ? TS : ''): string[] {
  const result = auditAgentFile({ path: name, content: header + code });
  if (result === null || result === 'broken') return [String(result)];
  return finishAgentFile(result.report, new Set()).findings.map(({ ruleId, line, severity }) => `${ruleId.replace('agent/', '')}@${line - lines(header)}${severity === AGENT_RULES[ruleId as keyof typeof AGENT_RULES].severity ? '' : ` ${severity}`}`);
}
const tool = (schema: string, parameters: string, body: string): string => `server.tool('t', ${schema}, async (${parameters}) => {\n${body}\n});`;
const TEXT = '{ v: z.string() }';

describe('tools in TypeScript', () => {
  it.each([
    ['a template in exec', tool(TEXT, '{ v }', 'exec(`ls ${v}`);'), ['tool-shell@2']],
    ['the whole command', tool(TEXT, 'args', 'exec(args.v);'), ['tool-shell@2']],
    ['a value that moved on', tool(TEXT, '{ v }', 'const a = v.trim();\nconst b = `ls ${a}`;\nexec(b);'), ['tool-shell@4']],
    ['promisify', `import { promisify } from 'node:util';\nconst run = promisify(exec);\n${tool(TEXT, '{ v }', 'await run(v);')}`, ['tool-shell@4']],
    ['spawn with a shell', tool(TEXT, '{ v }', "spawn('grep', [v], { shell: true });"), ['tool-shell@2']],
    ['bash -c', tool(TEXT, '{ v }', "spawn('bash', ['-c', v]);"), ['tool-shell@2']],
    ['a program that the model chooses', tool(TEXT, '{ v }', 'execFile(v, []);'), ['tool-shell@2']],
    ['a search for one bad word', tool(TEXT, '{ v }', "if (v.includes('rm')) throw new Error();\nexec(v);"), ['tool-shell@3']],
    ['a check of another field', tool(TEXT, 'args', 'if (!ALLOWED.includes(args.mode)) return;\nexec(args.v);'), ['tool-shell@3']],
    ['a check that does not stop', tool(TEXT, '{ v }', 'if (!ALLOWED.includes(v)) console.log(v);\nexec(v);'), ['tool-shell@3']],
    ['a check of the length', tool(TEXT, '{ v }', 'if (v.length > 100) throw new Error();\nexec(v);'), ['tool-shell@3']],
    ['a low-level handler', 'server.setRequestHandler(CallToolRequestSchema, async (request) => {\n  switch (request.params.name) {\n    case "run":\n      exec(request.params.arguments.command);\n  }\n});', ['tool-shell@4']],
    ['a handler with a name', 'async function run({ v }) {\n  exec(v);\n}\nserver.registerTool("t", { inputSchema: { v: z.string() } }, run);', ['tool-shell@2']],
    ['eval in a tool', tool(TEXT, '{ v }', 'return eval(v);'), ['model-output-exec@2']],
    ['a file at any path', tool(TEXT, '{ v }', 'await fs.writeFile(path.join(ROOT, v), "x");'), ['tool-file-write@2']],
    ['a file that is deleted', tool(TEXT, '{ v }', 'await fs.rm(v, { recursive: true });'), ['tool-file-write@2']],
    ['the target of a copy', tool(TEXT, '{ v }', 'await fs.copyFile("a", v);'), ['tool-file-write@2']],
    ['SQL in a template', tool(TEXT, '{ v }', "return db.query(`SELECT * FROM users WHERE id = '${v}'`);"), ['tool-sql@2']],
    ['SQL with +', tool(TEXT, '{ v }', 'const q = "DELETE FROM users WHERE id = " + v;\nreturn db.query(q);'), ['tool-sql@3']],
    ['any query', tool('{ sql: z.string() }', '{ sql }', 'return db.query(sql);'), ['tool-sql@2']],
  ])('finds %s', (_, code, expected) => expect(found('a.ts', code)).toEqual(expected));

  it.each([
    ['a list of arguments', tool(TEXT, '{ v }', "execFile('ls', ['--', v]);")],
    ['a fixed list in the schema', tool("{ v: z.enum(['a', 'b']) }", '{ v }', 'exec(v);')],
    ['a number', tool('{ v: z.number().int() }', 'args', 'exec(`sleep ${args.v}`);')],
    ['a pattern in the schema', tool('{ v: z.string().regex(/^[a-z]+$/) }', '{ v }', 'exec(v);')],
    ['a JSON schema with fixed values', "server.addTool({ name: 't', parameters: { type: 'object', properties: { v: { type: 'string', enum: ['a'] } } }, execute: async ({ v }) => { exec(v); } });"],
    ['an allowlist that throws', tool(TEXT, '{ v }', "if (!ALLOWED.includes(v)) throw new Error('no');\nexec(v);")],
    ['an allowlist around the call', tool(TEXT, '{ v }', 'if (ALLOWED.has(v)) exec(v);')],
    ['an allowlist for the same field', tool(TEXT, 'args', 'if (!ALLOWED.includes(args.v)) return;\nexec(args.v);')],
    ['a pattern', tool(TEXT, '{ v }', "if (!/^[a-z]+$/.test(v)) return;\nexec(v);")],
    ['a switch over the value', tool(TEXT, '{ v }', "switch (v) { case 'a': exec(v); }")],
    ['a lookup in a fixed table', tool(TEXT, '{ v }', 'exec(COMMANDS[v]);')],
    ['a number out of the text', tool(TEXT, '{ v }', 'exec(`sleep ${Number(v)}`);')],
    ['a schema that is parsed first', "const Input = z.object({ v: z.enum(['a']) });\nserver.setRequestHandler(CallToolRequestSchema, async (request) => {\n  const { v } = Input.parse(request.params.arguments);\n  exec(v);\n});"],
    ['a path inside of one folder', tool(TEXT, '{ v }', "const file = path.resolve(ROOT, v);\nif (!file.startsWith(ROOT + path.sep)) throw new Error('no');\nawait fs.writeFile(file, 'x');")],
    ['a function that checks the path', tool(TEXT, '{ v }', "await assertInside(ROOT, v);\nawait fs.writeFile(v, 'x');")],
    ['only the name of a file', tool(TEXT, '{ v }', "await fs.writeFile(path.join(ROOT, path.basename(v)), 'x');")],
    ['the content of a file', tool(TEXT, '{ v }', "await fs.writeFile('/srv/note.txt', v);")],
    ['reading a file', tool(TEXT, '{ v }', 'return fs.readFile(v);')],
    ['SQL with parameters', tool(TEXT, '{ v }', "return db.query('SELECT * FROM users WHERE id = $1', [v]);")],
    ['a search that is no database', tool('{ query: z.string() }', '{ query }', 'return index.query({ text: query });')],
    ['a command outside of a tool', 'export const build = (target) => exec(`make ${target}`);'],
    ['a list of tools', 'server.setRequestHandler(ListToolsRequestSchema, async (request) => { exec(request.params.cursor); });'],
  ])('accepts %s', (_, code) => expect(found('a.ts', code)).toEqual([]));

  it('knows the tools of other packages', () => {
    const body = "import { exec } from 'node:child_process';\n";
    for (const code of [
      "import { tool } from 'ai';\nexport const t = tool({ parameters: z.object({ v: z.string() }), execute: async ({ v }) => { exec(v); } });",
      "import { tool } from '@langchain/core/tools';\nexport const t = tool(async ({ v }) => { exec(v); }, { name: 't', schema: z.object({ v: z.string() }) });",
      "import { DynamicTool } from '@langchain/core/tools';\nexport const t = new DynamicTool({ name: 't', func: async (v) => { exec(v); } });",
      "import { tool } from '@openai/agents';\nexport const t = tool({ name: 't', async execute({ v }) { exec(v); } });",
      "import { FastMCP } from 'fastmcp';\nserver.addTool({ name: 't', execute: async (args) => { exec(args.v); } });",
    ]) expect(found('a.ts', code, body), code).toEqual(['tool-shell@2']);
    expect(found('a.ts', "const tool = (f) => f;\ntool(async (v) => { exec(v); });", "import { exec } from 'node:child_process';\n")).toEqual(['null']);
  });
});

describe('models and prompts in TypeScript', () => {
  const ASK = 'const r = await client.messages.create({});\n';
  it.each([
    ['eval of an answer', `${ASK}eval(r.content[0].text);`, ['model-output-exec@2']],
    ['new Function', `${ASK}const f = new Function(r.content[0].text);`, ['model-output-exec@2']],
    ['a command from an answer', `${ASK}const code = r.content[0].text;\nexec(code);`, ['model-output-exec@3']],
    ['a call that the model asks for', 'for (const toolCall of message.tool_calls) {\n  const input = JSON.parse(toolCall.function.arguments);\n  exec(input.command);\n}', ['model-output-exec@3']],
    ['a path from an answer', `${ASK}await fs.unlink(r.content[0].text);`, ['model-output-exec@2 HIGH']],
    ['a request in the system prompt', "app.post('/', async (req) => {\n  await client.messages.create({ system: `Help. ${req.body.about}`, messages: [] });\n});", ['prompt-injection@2']],
    ['a parameter in the system prompt', "export const ask = (userInput: string) => client.messages.create({\n  messages: [{ role: 'system', content: 'Rules. ' + userInput }],\n});", ['prompt-injection@2']],
    ['a page in the system prompt', 'const page = await fetch(url);\nconst text = await page.text();\nawait client.messages.create({ system: `Use ${text}`, messages: [] });', ['prompt-injection@3']],
  ])('finds %s', (_, code, expected) => expect(found('a.ts', code)).toEqual(expected));

  it.each([
    ['data from an answer', `${ASK}const data = JSON.parse(r.content[0].text);\nconsole.log(data);`],
    ['an action from a fixed list', `${ASK}const name = r.content[0].text;\nif (!ACTIONS.has(name)) throw new Error('no');\nexec(name);`],
    ['a question as a user message', "export const ask = (question: string) => client.messages.create({ system: 'Rules.', messages: [{ role: 'user', content: question }] });"],
    ['the date in the system prompt', 'await client.messages.create({ system: `Today is ${new Date().toISOString()}`, messages: [] });'],
    ['a fixed text with such a name', "const userPrompt = 'Hello';\nawait client.messages.create({ system: `Rules. ${userPrompt}`, messages: [] });"],
  ])('accepts %s', (_, code) => expect(found('a.ts', code)).toEqual([]));
});

describe('keys, servers and settings in TypeScript', () => {
  const HTTP = "import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';\n";
  it.each([
    ['a key in the code', `const c = new Anthropic({ apiKey: '${TOKEN}' });`, ['shared-credential@1 CRITICAL']],
    ['a token in a header', `fetch(url, { headers: { Authorization: 'Bearer ${TOKEN}' } });`, ['shared-credential@1 CRITICAL']],
    ['the key of an administrator', 'const key = process.env.ADMIN_API_KEY;', ['shared-credential@1 MEDIUM']],
    ['the administrator of a database', 'const url = `postgres://postgres:${process.env.PASSWORD}@db/shop`;', ['shared-credential@1 MEDIUM']],
    ['every network', `${HTTP}app.listen(3000, '0.0.0.0');`, ['insecure-transport@2']],
    ['every network, set in an object', `${HTTP}app.listen({ port: 3000, host: '::' });`, ['insecure-transport@2']],
    ['every network by default', `${HTTP}app.listen(3000, () => {});`, ['insecure-transport@2 MEDIUM']],
    ['a login without TLS', `${HTTP}app.use(requireBearerAuth({}));\napp.listen(3000, '0.0.0.0');`, ['insecure-transport@3 LOW']],
    ['an agent that never asks', "query({ prompt: 'x', options: { permissionMode: 'bypassPermissions' } });", ['broad-access@1']],
    ['a switched off check', 'new RequestsTool({ allowDangerousRequests: true });', ['broad-access@1']],
  ])('finds %s', (_, code, expected) => expect(found('a.ts', code)).toEqual(expected));

  it.each([
    ['a key from the environment', 'const c = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });'],
    ['a placeholder', "const c = new Anthropic({ apiKey: '<your key>' });"],
    ['this computer only', `${HTTP}app.listen(3000, '127.0.0.1');`],
    ['a host from the environment', `${HTTP}app.listen(3000, process.env.HOST);`],
    ['a login and TLS', `${HTTP}import https from 'node:https';\napp.use(requireBearerAuth({}));\nhttps.createServer(options, app).listen(443, '0.0.0.0');`],
    ['a web server without MCP over HTTP', "app.listen(3000, '0.0.0.0');"],
    ['an agent that asks', "query({ prompt: 'x', options: { permissionMode: 'default' } });"],
  ])('accepts %s', (_, code) => expect(found('a.ts', code)).toEqual([]));

  it('leaves other files alone, and says when it cannot read one', () => {
    expect(found('a.ts', 'exec(`ls ${x}`);', "import { exec } from 'node:child_process';\n")).toEqual(['null']);
    expect(found('a.ts', '}}}} const = ;', TS)).toEqual(['broken']);
  });
});

const pyTool = (parameters: string, body: string): string => `@mcp.tool()\ndef t(${parameters}):\n${body.split('\n').map((line) => `    ${line}`).join('\n')}\n`;

describe('Python', () => {
  it.each([
    ['shell=True', pyTool('v: str', '"""Runs os.system(x)."""\nreturn subprocess.run(v, shell=True)'), ['tool-shell@4']],
    ['os.system', pyTool('v: str', "os.system(f'ls {v}')"), ['tool-shell@3']],
    ['bash -c', pyTool('v: str', "subprocess.run(['bash', '-c', v])"), ['tool-shell@3']],
    ['a program that the model chooses', pyTool('v: str', 'parts = v.split()\nsubprocess.run(parts)'), ['tool-shell@4']],
    ['a call over several lines', pyTool('v: str', 'subprocess.run(\n    v,\n    shell=True,\n)'), ['tool-shell@3']],
    ['a check that has ended', pyTool('v: str', 'if v in ALLOWED:\n    log(v)\nos.system(v)'), ['tool-shell@5']],
    ['a search for one bad word', pyTool('v: str', "if 'rm' in v:\n    raise ValueError('no')\nos.system(v)"), ['tool-shell@5']],
    ['a check that does not stop', pyTool('v: str', "if v not in ALLOWED:\n    log(v)\nos.system(v)"), ['tool-shell@5']],
    ['a tool as a class', 'class T(BaseTool):\n    def _run(self, command: str) -> str:\n        return os.popen(command).read()\n', ['tool-shell@3']],
    ['a function on one line', '@function_tool\ndef calc(v: str) -> str: return str(eval(v))\n', ['model-output-exec@2']],
    ['a file that is written', pyTool('v: str', "with open(v, 'w') as f:\n    f.write('x')"), ['tool-file-write@3']],
    ['a path that is written', pyTool('v: str', "(ROOT / v).write_text('x')"), ['tool-file-write@3']],
    ['a folder that is deleted', pyTool('v: str', 'shutil.rmtree(v)'), ['tool-file-write@3']],
    ['SQL in an f-string', pyTool('v: str', "db.execute(f\"SELECT * FROM users WHERE name = '{v}'\")"), ['tool-sql@3']],
    ['SQL over several lines', pyTool('v: str', 'query = f"""\n  SELECT * FROM users\n  WHERE name = \'{v}\'\n"""\ndb.execute(query)'), ['tool-sql@7']],
    ['any query', pyTool('sql: str', 'return db.execute(sql).fetchall()'), ['tool-sql@3']],
    ['exec of an answer', "r = client.messages.create(model='x')\ncode = r.content[0].text\nexec(code)\n", ['model-output-exec@3']],
    ['eval right at the call', "eval(llm.invoke('2+2').content)\n", ['model-output-exec@1']],
    ['a call that the model asks for', "args = json.loads(tool_call.function.arguments)\nsubprocess.run(args['cmd'], shell=True)\n", ['model-output-exec@2']],
    ['a question in the system prompt', "def ask(question: str):\n    return client.messages.create(system=f'Help. {question}', messages=[])\n", ['prompt-injection@2']],
    ['a system message over several lines', 'def ask(user_input):\n    messages = [\n        {"role": "system", "content": f"Rules {user_input}"},\n    ]\n', ['prompt-injection@3']],
    ['a page in the instructions', "page = requests.get(url).text\nagent = Agent(instructions='Use this: ' + page)\n", ['prompt-injection@2']],
    ['a key in the code', `c = Anthropic(api_key='${TOKEN}')\n`, ['shared-credential@1 CRITICAL']],
    ['the key of an administrator', "key = os.getenv('ADMIN_API_KEY')\n", ['shared-credential@1 MEDIUM']],
    ['every network', "mcp.run(transport='sse', host='0.0.0.0')\n", ['insecure-transport@1']],
    ['a login without TLS', "app = FastMCP('x', auth=provider)\napp.run(transport='http', host='0.0.0.0')\n", ['insecure-transport@2 LOW']],
    ['a free shell', 'tools = [ShellTool()]\n', ['broad-access@1']],
    ['a switched off check', 'agent = create_agent(llm, allow_dangerous_code=True)\n', ['broad-access@1']],
  ])('finds %s', (_, code, expected) => expect(found('a.py', code)).toEqual(expected));

  it.each([
    ['a list of arguments', pyTool('v: str', "subprocess.run(['ls', '--', v])")],
    ['a number', pyTool('v: int', "os.system(f'sleep {v}')")],
    ['fixed values', pyTool("v: Literal['a', 'b']", 'os.system(v)')],
    ['an allowlist that raises', pyTool('v: str', "if v not in ALLOWED:\n    raise ValueError('no')\nos.system(v)")],
    ['an allowlist around the call', pyTool('v: str', 'if v in ALLOWED:\n    os.system(v)')],
    ['a pattern', pyTool('v: str', "if not re.fullmatch(r'[a-z]+', v):\n    return 'no'\nos.system(v)")],
    ['quotes for the shell', pyTool('v: str', "v = shlex.quote(v)\nos.system(f'ls {v}')")],
    ['a number out of the text', pyTool('v: str', "n = int(v)\nos.system(f'sleep {n}')")],
    ['another value with the same name', pyTool('v: str', "v = 'fixed'\nos.system(v)")],
    ['a path inside of one folder', pyTool('v: str', "full = (ROOT / v).resolve()\nif not full.is_relative_to(ROOT):\n    raise ValueError('no')\nfull.write_text('x')")],
    ['a function that checks the path', pyTool('v: str', "validate_path(v)\nos.remove(v)")],
    ['reading a file', pyTool('v: str', 'with open(v) as f:\n    return f.read()')],
    ['SQL with parameters', pyTool('v: str', "db.execute('SELECT * FROM users WHERE name = ?', (v,))")],
    ['a command outside of a tool', "def build(target: str):\n    os.system(f'make {target}')\n"],
    ['data from an answer', "r = client.messages.create(model='x')\ndata = json.loads(r.content[0].text)\nprint(data)\n"],
    ['a question as a user message', "def ask(question: str):\n    return client.messages.create(system='Help.', messages=[{'role': 'user', 'content': question}])\n"],
    ['a key from the environment', "c = Anthropic(api_key=os.environ['ANTHROPIC_API_KEY'])\n"],
    ['this computer only', "mcp.run(transport='sse', host='127.0.0.1')\n"],
    ['a comment and a text about it', "# os.system(v) and eval(answer)\nnote = 'exec(code) is dangerous'\n"],
  ])('accepts %s', (_, code) => expect(found('a.py', code)).toEqual([]));

  it('leaves other files alone', () => expect(found('a.py', 'import os\nos.system(x)\n', '')).toEqual(['null']));
});

describe('settings files', () => {
  const servers = (server: object, name = '.cursor/mcp.json'): string[] => found(name, JSON.stringify({ mcpServers: { s: server } }, null, 1));

  it.each([
    ['the whole disk', { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] }, ['broad-access@8']],
    ['the home folder', { command: 'npx', args: ['@modelcontextprotocol/server-filesystem@2.1.0', '/Users/jane'] }, ['broad-access@7']],
    ['a free shell', { command: '/bin/bash' }, ['broad-access@4']],
    ['a server for commands', { command: 'npx', args: ['-y', 'mcp-server-commands'] }, ['broad-access@3 MEDIUM']],
    ['every tool without a question', { command: 'x', autoApprove: ['*'] }, ['broad-access@5']],
    ['a privileged container', { command: 'docker', args: ['run', '--privileged', '-v', '/:/host', 'x'] }, ['broad-access@7', 'broad-access@9']],
    ['a token', { command: 'x', env: { GITHUB_TOKEN: TOKEN } }, ['shared-credential@6 CRITICAL']],
    ['a token in a header', { url: 'https://x.example', headers: { Authorization: `Bearer ${TOKEN}` } }, ['shared-credential@6 CRITICAL']],
    ['a token in an argument', { command: 'x', args: [`--api-key=${TOKEN}`] }, ['shared-credential@6 CRITICAL']],
    ['a token after an argument', { command: 'x', args: ['--token', TOKEN] }, ['shared-credential@7 CRITICAL']],
    ['a password in an address', { command: 'x', args: ['postgres://app:Tr0ub4dor@db/shop'] }, ['shared-credential@6']],
    ['the key of an administrator', { command: 'x', env: { ADMIN_TOKEN: '${env:ADMIN_TOKEN}' } }, ['shared-credential@6 MEDIUM']],
    ['plain HTTP', { url: 'http://tools.example.com/sse' }, ['insecure-transport@4']],
    ['plain HTTP behind a bridge', { command: 'npx', args: ['mcp-remote', 'http://tools.example.com/sse'] }, ['insecure-transport@7']],
    ['every network', { command: 'x', args: ['--host', '0.0.0.0'] }, ['insecure-transport@7']],
  ])('finds %s', (_, server, expected) => expect(servers(server)).toEqual(expected));

  it.each([
    ['one folder', { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/Users/jane/shop'] }],
    ['a variable', { command: 'x', env: { GITHUB_TOKEN: '${env:GITHUB_TOKEN}' } }],
    ['a prompt for the key', { url: 'https://x.example/mcp', headers: { Authorization: 'Bearer ${input:key}' } }],
    ['this computer', { url: 'http://localhost:3000/sse' }],
    ['QrypSol itself', { command: 'npx', args: ['-y', 'qrypsol', 'mcp'] }],
    ['a script', { command: 'bash', args: ['-c', 'node server.js'] }],
  ])('accepts %s', (_, server) => expect(servers(server)).toEqual([]));

  it('reads the files of other programs, with comments', () => {
    expect(found('.vscode/mcp.json', '{\n  // tools\n  "servers": { /* one */\n    "s": { "url": "http://x.example" } // "https://y"\n  }\n}')).toEqual(['insecure-transport@4']);
    expect(found('claude_desktop_config.json', '{"mcpServers":{"s":{"command":"sh"}}}')).toEqual(['broad-access@1']);
    expect(found('.claude/settings.json', '{"permissions":{"allow":["Bash(*)","Bash(npm test:*)"]}}')).toEqual(['broad-access@1']);
    expect(found('.claude/settings.local.json', '{"permissions":{"defaultMode":"bypassPermissions"}}')).toEqual(['broad-access@1']);
    expect(found('config/agents.yaml', 'a:\n  backstory: x\n  code_execution_mode: unsafe\n')).toEqual(['broad-access@3']);
    expect(found('servers.yaml', 'mcpServers:\n  s:\n    url: http://x.example/sse\n')).toEqual(['insecure-transport@3']);
  });

  it('leaves other files alone', () => {
    expect(found('package.json', '{"name":"x"}')).toEqual(['null']);
    expect(found('docs.json', '{"text":"set mcpServers here"}')).toEqual(['null']);
    expect(found('mcp.json', 'not json at all {{{')).toEqual(['null']);
  });
});

describe('qrypsol agent-audit', () => {
  afterEach(() => vi.restoreAllMocks());
  const plain = (text: string): string => stripVTControlCharacters(text);

  it('finds every kind of problem in the vulnerable app, and nothing in the safe one', async () => {
    const run = await auditAgents(path.join(APP, 'vulnerable'));
    expect([...new Set(run.findings.map(({ ruleId }) => ruleId))].sort()).toEqual(Object.keys(AGENT_RULES).sort());
    expect(run.findings).toHaveLength(21);
    expect(run.files.code.sort()).toEqual(['assistant.ts', 'server.ts', 'tools.py']);
    expect(run.files.config.sort()).toEqual(['.claude/settings.json', '.cursor/mcp.json', 'config/agents.yaml']);
    const safe = await auditAgents(path.join(APP, 'safe'));
    expect(safe.findings).toEqual([]);
    expect(safe.files.code).toHaveLength(3);
    expect(safe.files.config).toHaveLength(3);
    expect(plain(renderAgents(safe, 100))).toContain('8 of 8 checks passed.');
  });

  it('never shows a key', async () => {
    const run = await auditAgents(path.join(APP, 'vulnerable'));
    const everything = JSON.stringify(run) + renderAgents(run, 100);
    expect(everything).not.toContain('q7Rk2vXp9L');
    expect(everything).toContain('[REDACTED]');
  });

  it('sets the exit code, and follows comments and settings', async () => {
    const output: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...args) => void output.push(args.join(' ')));
    expect(await runAgentAudit(path.join(APP, 'vulnerable'), { failOn: 'CRITICAL' })).toBe(true);
    expect(await runAgentAudit(path.join(APP, 'vulnerable'), {})).toBe(false);
    expect(await runAgentAudit(path.join(APP, 'safe'), { failOn: 'LOW' })).toBe(false);
    expect(plain(output.join('\n'))).toMatch(/Gate failed: 6 findings are critical/);

    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-agents-'));
    try {
      await fs.writeFile(path.join(root, 'a.py'), `${PY}# qrypsol-ignore agent/broad-access only in our sandbox\ntools = [ShellTool()]\nkey = os.getenv('ADMIN_API_KEY')\n`);
      await fs.writeFile(path.join(root, '.qrypsolrc.json'), '{"disabledRuleIds":["agent/shared-credential"]}');
      const run = await auditAgents(root);
      expect(run.findings).toEqual([]);
      expect(plain(renderAgents(run, 100))).toMatch(/1 finding is hidden by qrypsol-ignore[\s\S]*Turned off in \.qrypsolrc\.json: agent\/shared-credential/);
    } finally {
      await fs.rm(root, { recursive: true, force: true });
    }
  });

  it('says when there is nothing to check', async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-agents-'));
    try {
      await fs.writeFile(path.join(root, 'a.ts'), 'export {};\n');
      expect(plain(renderAgents(await auditAgents(root), 80))).toMatch(/^Nothing to check in .*\nNo AI agents, tools or MCP servers were found/);
    } finally {
      await fs.rm(root, { recursive: true, force: true });
    }
  });

  it('stays quick on files that are made to be slow', () => {
    const slow: [string, string][] = [
      ['a.py', `${PY}${'x = ('.repeat(20_000)}`],
      ['a.py', `${PY}${'os.system('.repeat(20_000)}`],
      ['a.py', `${PY}${'f"{'.repeat(30_000)}`],
      ['a.py', `${PY}@mcp.tool()\ndef t(v: str):\n${'    v = v + "select "\n'.repeat(10_000)}`],
      ['mcp.json', `{"mcpServers":{"a":{}}} ${'/* '.repeat(200_000)}`],
      ['mcp.json', `{"mcpServers":{"a":{"args":[${'"-v",'.repeat(50_000)}"x"]}}}`],
      ['a.ts', `${TS}${"server.tool('t', {}, async (v) => { exec(v); });\n".repeat(3000)}`],
    ];
    const times: [number, string][] = [];
    for (const [name, content] of slow) {
      const started = performance.now();
      auditAgentFile({ path: name, content });
      times.push([Math.round(performance.now() - started), `${name} ${content.slice(-30)}`]);
    }
    expect(times.filter(([ms]) => ms > 2000)).toEqual([]);
  });
});
