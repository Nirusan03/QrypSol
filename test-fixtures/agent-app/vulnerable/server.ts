// An MCP server for the team of a small shop. Do not copy it: every tool in here can be turned against its owner.
import { exec } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import express from 'express';
import pg from 'pg';
import { z } from 'zod';

const run = promisify(exec);
const db = new pg.Pool({ connectionString: process.env.ADMIN_DATABASE_URL });
const server = new McpServer({ name: 'shop', version: '1.0.0' });

server.registerTool('check_host', { description: 'Checks if a server answers', inputSchema: { host: z.string() } }, async ({ host }) => {
  const { stdout } = await run(`ping -c 1 ${host}`);
  return { content: [{ type: 'text', text: stdout }] };
});

server.registerTool('find_orders', { description: 'Finds the orders of a customer', inputSchema: { customer: z.string() } }, async ({ customer }) => {
  const { rows } = await db.query(`SELECT * FROM orders WHERE customer = '${customer}'`);
  return { content: [{ type: 'text', text: JSON.stringify(rows) }] };
});

server.registerTool('save_note', { description: 'Saves a note', inputSchema: { file: z.string(), text: z.string() } }, async (args) => {
  await writeFile(path.join('/srv/notes', args.file), args.text);
  return { content: [{ type: 'text', text: 'Saved.' }] };
});

const app = express();
app.post('/mcp', async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, '0.0.0.0');
