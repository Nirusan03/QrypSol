import { serve } from '../mcp/server.js';
import { TOOLS } from '../mcp/tools.js';
import { VERSION } from '../version.js';

/** Serves until the agent closes the connection. */
export async function runMcp(): Promise<void> {
  // The agent reads standard output, so nothing else may write to it.
  const log = (text: string): void => void process.stderr.write(`qrypsol mcp: ${text}\n`);
  console.log = console.info = (...values: unknown[]) => log(values.map(String).join(' '));
  // The agent has gone away. There is nobody left to answer.
  process.stdout.on('error', () => process.exit(0));
  if (process.stdin.isTTY) log(`version ${VERSION} is waiting for an MCP client on standard input. Add it to your agent's settings instead of running it by hand. Press Ctrl+C to stop.`);
  await serve({ input: process.stdin, output: process.stdout, tools: TOOLS, log });
}
