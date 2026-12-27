import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { CONTENT_SECURITY_POLICY, isAllowedRequest, isOwnPage, serveFile, webPreferences } from '../src/main/security.js';
import { CHANNELS } from '../src/shared/api.js';
import { TempDir } from './helpers.js';

describe('window', () => {
  it('runs the page in a sandbox, without Node.js', () => {
    expect(webPreferences('/preload.cjs')).toEqual({
      preload: '/preload.cjs',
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
  });

  it('has a policy without inline code, evaluation or connections', () => {
    expect(CONTENT_SECURITY_POLICY).toContain("default-src 'none'");
    expect(CONTENT_SECURITY_POLICY).toContain("script-src 'self';");
    expect(CONTENT_SECURITY_POLICY).toContain("connect-src 'none'");
    expect(CONTENT_SECURITY_POLICY).not.toMatch(/unsafe|https?:|\*/);
  });

  it('knows its own page', () => {
    expect(isOwnPage('app://qrypsol/index.html')).toBe(true);
    for (const url of ['app://other/index.html', 'app://qrypsol.evil/', 'https://qrypsol/', 'file:///index.html', 'about:blank', '', undefined]) expect(isOwnPage(url), String(url)).toBe(false);
    expect(isOwnPage('http://localhost:5173/', 'http://localhost:5173')).toBe(true);
    expect(isOwnPage('http://localhost:5173/')).toBe(false);
  });

  it('lets no request out', () => {
    expect(isAllowedRequest('app://qrypsol/assets/index.js')).toBe(true);
    for (const url of ['https://example.com/', 'http://127.0.0.1/', 'wss://example.com', 'file:///etc/passwd', 'ftp://a/']) expect(isAllowedRequest(url), url).toBe(false);
    expect(isAllowedRequest('ws://localhost:5173/?token=1', 'http://localhost:5173')).toBe(true);
    expect(isAllowedRequest('https://example.com/', 'http://localhost:5173')).toBe(false);
  });
});

describe('serveFile', () => {
  let dir: TempDir;
  beforeEach(() => {
    dir = new TempDir();
    dir.write({ 'app/index.html': '<p>hi</p>', 'app/assets/a.js': '1', 'secret.txt': 'no' });
  });
  afterEach(() => dir.remove());

  it('serves the interface with its policy', async () => {
    const page = await serveFile(dir.file('app'), 'app://qrypsol/index.html');
    expect(page.status).toBe(200);
    expect(page.headers.get('content-type')).toBe('text/html; charset=utf-8');
    expect(page.headers.get('content-security-policy')).toBe(CONTENT_SECURITY_POLICY);
    expect(page.headers.get('x-content-type-options')).toBe('nosniff');
    expect((await serveFile(dir.file('app'), 'app://qrypsol/assets/a.js')).headers.get('content-type')).toBe('text/javascript; charset=utf-8');
  });

  it('serves nothing else', async () => {
    for (const url of ['app://qrypsol/../secret.txt', 'app://qrypsol/%2e%2e/secret.txt', 'app://qrypsol/..%2fsecret.txt', 'app://qrypsol/%00', 'app://qrypsol/%', 'app://qrypsol/', 'app://qrypsol/nope.js', 'app://other/index.html']) {
      expect((await serveFile(dir.file('app'), url)).status, url).toBe(404);
    }
  });
});

describe('bridge', () => {
  it('has one method per channel, and gives the page no way to name a channel itself', () => {
    const source = readFileSync(new URL('../src/preload/index.ts', import.meta.url), 'utf8');
    expect(source.match(/exposeInMainWorld\(/g)).toHaveLength(1);
    expect(source).toContain("exposeInMainWorld('qrypsol', api)");
    for (const channel of CHANNELS) expect(source, channel).toMatch(new RegExp(`${channel}: `));
    expect(source).not.toMatch(/exposeInMainWorld\([^)]*ipcRenderer|=> ipcRenderer\.(?:send|on)\b/);
  });
});
