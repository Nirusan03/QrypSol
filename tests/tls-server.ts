import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';

/** A local HTTPS server with a new self-signed certificate and no security headers. */
export async function startTlsServer(): Promise<{ url: string; close: () => void }> {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qrypsol-tls-'));
  const file = (name: string): string => path.join(dir, name);
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', '/CN=localhost', '-keyout', file('key'), '-out', file('crt')], { stdio: 'ignore' });
    const server = https.createServer({ key: readFileSync(file('key')), cert: readFileSync(file('crt')) }, (_, response) => response.end('ok'));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return { url: `https://127.0.0.1:${(server.address() as AddressInfo).port}/`, close: () => server.close() };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
