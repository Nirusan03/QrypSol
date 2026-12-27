import { promises as fs } from 'node:fs';
import path from 'node:path';
import type { WebPreferences } from 'electron';

export const SCHEME = 'app';
export const PAGE = `${SCHEME}://qrypsol/index.html`;

export const CONTENT_SECURITY_POLICY = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

export const webPreferences = (preload: string): WebPreferences => ({
  preload,
  contextIsolation: true,
  nodeIntegration: false,
  nodeIntegrationInWorker: false,
  nodeIntegrationInSubFrames: false,
  sandbox: true,
  webSecurity: true,
  webviewTag: false,
  // Chromium downloads its dictionaries.
  spellcheck: false,
});

function parse(url: string | undefined): URL | null {
  try {
    return new URL(url ?? '');
  } catch {
    return null;
  }
}

/** `devServer` is only set by `npm run dev`. */
export function isOwnPage(url: string | undefined, devServer?: string): boolean {
  const parsed = parse(url);
  return parsed !== null && ((parsed.protocol === `${SCHEME}:` && parsed.host === 'qrypsol') || (devServer !== undefined && parsed.origin === new URL(devServer).origin));
}

/** The interface has no reason to use the network. Probes run in the main process and do not come through here. */
export function isAllowedRequest(url: string, devServer?: string): boolean {
  const parsed = parse(url);
  if (!parsed) return false;
  return isOwnPage(url, devServer) || ['devtools:', 'data:', 'blob:'].includes(parsed.protocol) || (devServer !== undefined && parsed.protocol === 'ws:' && parsed.host === new URL(devServer).host);
}

const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
};

/** Answers a request for app://qrypsol/ from the folder with the built interface. */
export async function serveFile(root: string, url: string): Promise<Response> {
  const missing = new Response('Not found', { status: 404 });
  if (!isOwnPage(url)) return missing;
  try {
    const file = path.join(root, decodeURIComponent(new URL(url).pathname));
    const type = TYPES[path.extname(file)];
    if (!type || !file.startsWith(root + path.sep)) return missing;
    return new Response(new Uint8Array(await fs.readFile(file)), {
      headers: { 'content-type': type, 'content-security-policy': CONTENT_SECURITY_POLICY, 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' },
    });
  } catch {
    return missing;
  }
}
