// The same MCP server. Every tool has one fixed task, and checks what it gets.
import { execFile } from 'node:child_process';
import { realpath, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import express from 'express';
import pg from 'pg';
import { z } from 'zod';
import { verifier } from './login.js';

const run = promisify(execFile);
// A database user that can only read the orders.
const db = new pg.Pool({ connectionString: process.env.ORDERS_READER_URL });
const server = new McpServer({ name: 'shop', version: '1.0.0' });
const NOTES = '/srv/notes';

server.registerTool('check_host', { description: 'Checks if one of our servers answers', inputSchema: { host: z.enum(['web', 'db', 'mail']) } }, async ({ host }) => {
  const { stdout } = await run('ping', ['-c', '1', `${host}.shop.internal`]);
  return { content: [{ type: 'text', text: stdout }] };
});

server.registerTool('find_orders', { description: 'Finds the orders of a customer', inputSchema: { customer: z.string().max(100) } }, async ({ customer }) => {
  const { rows } = await db.query('SELECT id, total FROM orders WHERE customer = $1 LIMIT 50', [customer]);
  return { content: [{ type: 'text', text: JSON.stringify(rows) }] };
});

server.registerTool('save_note', { description: 'Saves a note', inputSchema: { file: z.string(), text: z.string() } }, async (args) => {
  const folder = await realpath(NOTES);
  const target = path.resolve(folder, args.file);
  if (!target.startsWith(folder + path.sep)) throw new Error('A note has to stay in the folder for notes.');
  await writeFile(target, args.text, { flag: 'wx' });
  return { content: [{ type: 'text', text: 'Saved.' }] };
});

const app = express();
app.use('/mcp', requireBearerAuth({ verifier }));
app.post('/mcp', async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, '127.0.0.1');
