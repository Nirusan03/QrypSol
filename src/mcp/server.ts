import type { Readable, Writable } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import { UserError } from '../engine/errors.js';
import { VERSION } from '../version.js';
import { checkArguments, type InputSchema } from './schema.js';

/** Revisions without a session. Every request names its version. */
const STATELESS_VERSIONS = ['2026-07-28'];
/** Revisions that start with `initialize`, newest first. */
const SESSION_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];

const META = 'io.modelcontextprotocol/';
/** The tool list only changes with the program, so clients can keep it for a day. */
const CACHE = { ttlMs: 24 * 60 * 60 * 1000, cacheScope: 'public' };
/** Time that open calls get to finish after the client has closed the input. */
const GRACE_MS = 10_000;
const PROGRESS_INTERVAL_MS = 200;

const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;
const INTERNAL_ERROR = -32603;
const UNSUPPORTED_VERSION = -32022;

const SERVER_INFO = { name: 'qrypsol', title: 'QrypSol', version: VERSION };
const INSTRUCTIONS =
  'QrypSol checks code for leaked secrets, unsafe patterns and quantum-vulnerable cryptography. Everything runs on this machine, and detected secrets are redacted. ' +
  'Start with qrypsol_scan_path on the project folder, fix the critical findings first, and scan again to confirm. Use qrypsol_harden_iac for deployment files, ' +
  'qrypsol_agent_audit for AI agents and MCP servers, qrypsol_audit_certs for certificates and keys, qrypsol_scan_history for secrets in old commits, ' +
  'qrypsol_preview_fixes for diffs of deterministic fixes, qrypsol_apply_fixes to apply them once the user agrees, ' +
  'qrypsol_generate_cbom for an inventory of the cryptography in use, and qrypsol_probe_tls for a live HTTPS server.';

export interface ToolContext {
  /** Reports how far the call is. Throws when the client has cancelled it, so loops stop here. */
  progress: (done: number, message: string) => void;
}

export interface Tool {
  name: string;
  title: string;
  description: string;
  inputSchema: InputSchema;
  outputSchema: object;
  annotations: { readOnlyHint: boolean; destructiveHint: boolean; idempotentHint: boolean; openWorldHint: boolean };
  /** Arguments are checked against the schema first. */
  run: (args: Record<string, unknown>, context: ToolContext) => Promise<object>;
}

type Id = string | number;
type Json = Record<string, unknown>;

class RpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
    readonly data?: unknown,
  ) {
    super(message);
  }
}

const isObject = (value: unknown): value is Json => typeof value === 'object' && value !== null && !Array.isArray(value);
const isId = (value: unknown): value is Id => typeof value === 'string' || typeof value === 'number';

export interface ServeOptions {
  input: Readable;
  output: Writable;
  tools: readonly Tool[];
  /** Receives unexpected errors. Must not write to `output`. */
  log: (text: string) => void;
}

/**
 * A Model Context Protocol server over newline-delimited JSON-RPC. Serves both the stateless revision and the older
 * ones that begin with `initialize`. Resolves when the client has closed the input and open calls are finished.
 */
export async function serve({ input, output, tools, log }: ServeOptions): Promise<void> {
  const running = new Map<Id, AbortController>();
  const pending = new Set<Promise<void>>();
  const write = (message: object): void => void output.write(`${JSON.stringify(message)}\n`);

  const describe = ({ run: _, ...tool }: Tool): object => tool;

  /** Whether a request uses the stateless protocol. Throws when it does, but not correctly. */
  function isStateless(method: string, params: Json): boolean {
    const meta = isObject(params['_meta']) ? params['_meta'] : {};
    if (method !== 'server/discover' && !Object.keys(meta).some((key) => key === `${META}protocolVersion` || key === `${META}clientCapabilities`)) return false;
    const requested = meta[`${META}protocolVersion`];
    if (typeof requested !== 'string') throw new RpcError(INVALID_PARAMS, `Missing _meta field ${META}protocolVersion`);
    if (!STATELESS_VERSIONS.includes(requested)) throw new RpcError(UNSUPPORTED_VERSION, 'Unsupported protocol version', { supported: STATELESS_VERSIONS, requested });
    if (!isObject(meta[`${META}clientCapabilities`])) throw new RpcError(INVALID_PARAMS, `Missing _meta field ${META}clientCapabilities`);
    return true;
  }

  async function callTool(id: Id, params: Json): Promise<object> {
    const tool = tools.find(({ name }) => name === params['name']);
    if (!tool) throw new RpcError(INVALID_PARAMS, `Unknown tool: ${String(params['name'])}`);
    // The model can correct these mistakes itself, so they are results and not protocol errors.
    const failure = (text: string): object => ({ content: [{ type: 'text', text }], isError: true });
    const args = params['arguments'] ?? {};
    const problems = isObject(args) ? checkArguments(tool.inputSchema, args) : ['arguments must be an object'];
    if (problems.length > 0) return failure(`Wrong arguments for ${tool.name}: ${problems.join('. ')}.`);

    const controller = new AbortController();
    running.set(id, controller);
    const token = isObject(params['_meta']) ? params['_meta']['progressToken'] : undefined;
    let last = 0;
    let lastDone = 0;
    const progress = (done: number, message: string): void => {
      controller.signal.throwIfAborted();
      const now = Date.now();
      if (!isId(token) || done <= lastDone || now - last < PROGRESS_INTERVAL_MS) return;
      last = now;
      lastDone = done;
      write({ jsonrpc: '2.0', method: 'notifications/progress', params: { progressToken: token, progress: done, message } });
    };
    try {
      const structuredContent = await tool.run(args as Json, { progress });
      controller.signal.throwIfAborted();
      return { content: [{ type: 'text', text: JSON.stringify(structuredContent) }], structuredContent };
    } catch (error) {
      if (controller.signal.aborted) throw error;
      if (error instanceof UserError) return failure(error.message);
      log(`${tool.name} failed: ${(error as Error).stack ?? String(error)}`);
      return failure(`${tool.name} failed: ${(error as Error).message}`);
    } finally {
      running.delete(id);
    }
  }

  async function handle(id: Id, method: string, params: Json): Promise<object> {
    if (method === 'initialize') {
      const requested = String(params['protocolVersion']);
      return {
        protocolVersion: SESSION_VERSIONS.includes(requested) ? requested : SESSION_VERSIONS[0],
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
        instructions: INSTRUCTIONS,
      };
    }
    const stateless = isStateless(method, params);
    const complete = (result: object): object => (stateless ? { resultType: 'complete', ...result, _meta: { [`${META}serverInfo`]: SERVER_INFO } } : result);
    switch (method) {
      case 'server/discover':
        return complete({ supportedVersions: STATELESS_VERSIONS, capabilities: { tools: {} }, instructions: INSTRUCTIONS, ...CACHE });
      case 'tools/list':
        return complete({ tools: tools.map(describe), ...(stateless ? CACHE : {}) });
      case 'tools/call':
        return complete(await callTool(id, params));
      case 'ping':
        if (!stateless) return {};
    }
    throw new RpcError(METHOD_NOT_FOUND, `Method not found: ${method}`);
  }

  /** Returns the response, or null when there is nothing to say. */
  async function receive(message: unknown): Promise<object | null> {
    const id = isObject(message) && isId(message['id']) ? message['id'] : null;
    const error = (code: number, text: string, data?: unknown): object => ({ jsonrpc: '2.0', id, error: { code, message: text, ...(data === undefined ? {} : { data }) } });
    if (!isObject(message)) return error(INVALID_REQUEST, 'Invalid request');
    // This server never sends requests, so a response has nothing to match.
    if (message['method'] === undefined && ('result' in message || 'error' in message)) return null;
    const { jsonrpc, method, params = {} } = message;
    if (jsonrpc !== '2.0' || typeof method !== 'string' || ('id' in message && id === null)) return error(INVALID_REQUEST, 'Invalid request');
    if (id === null) {
      if (method === 'notifications/cancelled' && isObject(params) && isId(params['requestId'])) running.get(params['requestId'])?.abort();
      return null;
    }
    if (!isObject(params)) return error(INVALID_PARAMS, 'params must be an object');
    try {
      return { jsonrpc: '2.0', id, result: await handle(id, method, params) };
    } catch (problem) {
      if (problem instanceof RpcError) return error(problem.code, problem.message, problem.data);
      // A cancelled request gets no answer.
      if ((problem as Error).name === 'AbortError') return null;
      log((problem as Error).stack ?? String(problem));
      return error(INTERNAL_ERROR, 'Internal error');
    }
  }

  async function receiveLine(line: string): Promise<void> {
    let message: unknown;
    try {
      message = JSON.parse(line);
    } catch {
      write({ jsonrpc: '2.0', id: null, error: { code: PARSE_ERROR, message: 'Parse error' } });
      return;
    }
    // Revision 2025-03-26 has batches.
    if (Array.isArray(message) && message.length > 0) {
      const responses = (await Promise.all(message.map(receive))).filter((response) => response !== null);
      if (responses.length > 0) write(responses);
      return;
    }
    const response = await receive(message);
    if (response) write(response);
  }

  // Not node:readline, because it also breaks lines at U+2028, which JSON allows inside strings.
  const decoder = new StringDecoder('utf8');
  let buffer = '';
  const take = (line: string): void => {
    if (line.trim() === '') return;
    const task: Promise<void> = receiveLine(line).finally(() => pending.delete(task));
    pending.add(task);
  };
  for await (const chunk of input) {
    const lines = (buffer + decoder.write(chunk as Buffer)).split('\n');
    buffer = lines.pop() as string;
    for (const line of lines) take(line);
  }
  take(buffer);

  const timer = setTimeout(() => {
    for (const controller of running.values()) controller.abort();
  }, GRACE_MS);
  await Promise.all(pending);
  clearTimeout(timer);
}
