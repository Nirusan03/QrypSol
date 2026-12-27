import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import https from 'node:https';
import net, { type AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { stripVTControlCharacters } from 'node:util';
import chalk from 'chalk';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { renderProbe } from '../src/commands/probe.js';
import { clientSupportsHybrid, evaluateHeaders, evaluateTls, legacyTls, parseProbeUrl, probe, type Handshake, type ProbeCheck } from '../src/engine/probe.js';

const good: Handshake = {
  protocol: 'TLSv1.3',
  cipher: 'TLS_AES_256_GCM_SHA384',
  group: 'X25519MLKEM768',
  certificate: { type: 'ec', curve: 'prime256v1', subject: 'a', issuer: 'CA', validTo: '' },
  trustError: null,
};
const get = (checks: ProbeCheck[], name: string): ProbeCheck | undefined => checks.find((check) => check.name === name);
const tlsCheck = (name: string, change: Partial<Handshake>, hybrid = true): ProbeCheck | undefined => get(evaluateTls({ ...good, ...change }, hybrid), name);

describe('parseProbeUrl', () => {
  it('accepts hosts and https URLs only', () => {
    expect(parseProbeUrl('example.com').href).toBe('https://example.com/');
    expect(parseProbeUrl('https://example.com:8443/a').port).toBe('8443');
    // Login details must not reach the server or a report.
    expect(parseProbeUrl('https://user:pass@example.com/a').href).toBe('https://example.com/a');
    expect(() => parseProbeUrl('http://example.com')).toThrow('needs an https:// URL');
    expect(() => parseProbeUrl('https://')).toThrow('not a valid URL');
  });
});

describe('evaluateTls', () => {
  it('rates the protocol version', () => {
    expect(tlsCheck('TLS version', {})?.result).toBe('ok');
    expect(tlsCheck('TLS version', { protocol: 'TLSv1.2' })).toMatchObject({ value: 'TLS 1.2', result: 'MEDIUM' });
    expect(tlsCheck('TLS version', { protocol: 'TLSv1' })).toMatchObject({ value: 'TLS 1.0', result: 'HIGH' });
  });

  it('blames the server for a classical key exchange only when the client offered a hybrid one', () => {
    expect(tlsCheck('Key exchange', {})?.result).toBe('ok');
    expect(tlsCheck('Key exchange', { group: 'X25519' }, true)?.result).toBe('MEDIUM');
    expect(tlsCheck('Key exchange', { group: 'X25519' }, false)?.result).toBe('unknown');
    expect(tlsCheck('Key exchange', { protocol: 'TLSv1.2', group: 'X25519' }, false)?.result).toBe('MEDIUM');
    expect(tlsCheck('Key exchange', { protocol: 'TLSv1.2', group: null })).toMatchObject({ value: 'Static RSA', result: 'HIGH' });
    expect([clientSupportsHybrid('3.0.17'), clientSupportsHybrid('3.5.0'), clientSupportsHybrid('4.0.0')]).toEqual([false, true, true]);
  });

  it('rates ciphers and certificate keys', () => {
    expect(tlsCheck('Cipher suite', { cipher: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA' })?.result).toBe('HIGH');
    expect(tlsCheck('Cipher suite', { cipher: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA' })?.result).toBe('LOW');
    expect(tlsCheck('Certificate key', {})).toMatchObject({ value: 'ECDSA P-256', result: 'MEDIUM' });
    const certificate = { subject: 'a', issuer: 'CA', validTo: '' };
    expect(tlsCheck('Certificate key', { certificate: { ...certificate, type: 'rsa', bits: 2048 } })).toMatchObject({ value: 'RSA 2048', result: 'MEDIUM' });
    expect(tlsCheck('Certificate key', { certificate: { ...certificate, type: 'rsa', bits: 1024 } })?.result).toBe('HIGH');
    expect(tlsCheck('Certificate key', { certificate: { ...certificate, type: 'ml-dsa-65' } })?.result).toBe('ok');
    expect(tlsCheck('Certificate trust', { trustError: 'CERT_HAS_EXPIRED' })?.result).toBe('HIGH');
  });
});

describe('evaluateHeaders', () => {
  it('reports the four headers when they are missing', () => {
    expect(evaluateHeaders({}).map((check) => [check.name, check.result])).toEqual([
      ['Strict-Transport-Security', 'MEDIUM'],
      ['Content-Security-Policy', 'MEDIUM'],
      ['X-Content-Type-Options', 'LOW'],
      ['X-Frame-Options', 'LOW'],
    ]);
  });

  it('accepts frame-ancestors, and rejects an HSTS header that turns HSTS off', () => {
    const checks = evaluateHeaders({ 'content-security-policy': "frame-ancestors 'none'", 'strict-transport-security': 'max-age=0', 'x-content-type-options': 'nosniff' });
    expect(checks.map((check) => check.result)).toEqual(['MEDIUM', 'ok', 'ok', 'ok']);
  });
});

describe.runIf(spawnSync('openssl', ['version']).status === 0)('against a local server', () => {
  let dir: string;
  const servers: net.Server[] = [];
  const sockets = new Set<net.Socket>();
  const pem = (name: string): Buffer => readFileSync(path.join(dir, name));

  beforeAll(() => {
    dir = mkdtempSync(path.join(os.tmpdir(), 'qrypsol-tls-'));
    const make = (name: string, ...key: string[]): void => {
      const files = ['-keyout', path.join(dir, `${name}.key`), '-out', path.join(dir, `${name}.crt`)];
      execFileSync('openssl', ['req', '-x509', '-nodes', '-days', '2', '-subj', '/CN=localhost', ...key, ...files], { stdio: 'ignore' });
    };
    make('rsa', '-newkey', 'rsa:2048');
    execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-out', path.join(dir, 'ec.param')], { stdio: 'ignore' });
    make('ec', '-newkey', `ec:${path.join(dir, 'ec.param')}`);
  });
  afterEach(async () => {
    // close() waits for open connections, so drop them first.
    for (const socket of sockets) socket.destroy();
    sockets.clear();
    await Promise.all(servers.splice(0).map((server) => new Promise((resolve) => server.close(resolve))));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  async function listen(server: net.Server): Promise<string> {
    servers.push(server);
    server.on('connection', (socket: net.Socket) => sockets.add(socket));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return `https://localhost:${(server.address() as AddressInfo).port}`;
  }
  const serve = (certificate: string, options: https.ServerOptions, headers: Record<string, string>, status = 200): Promise<string> =>
    listen(https.createServer({ key: pem(`${certificate}.key`), cert: pem(`${certificate}.crt`), ...options }, (_, response) => response.writeHead(status, headers).end('ok')));

  it('inspects a TLS 1.2 server with an RSA certificate and no headers', async () => {
    const result = await probe(await serve('rsa', { maxVersion: 'TLSv1.2' }, {}));
    expect(get(result.checks, 'TLS version')?.value).toBe('TLS 1.2');
    expect(get(result.checks, 'Certificate key')?.value).toBe('RSA 2048');
    expect(get(result.checks, 'Certificate trust')).toMatchObject({ value: 'DEPTH_ZERO_SELF_SIGNED_CERT', result: 'HIGH' });
    expect(get(result.checks, 'Content-Security-Policy')?.value).toBe('Missing');
    expect(renderProbe(result)).toContain('items need attention');
  });

  it('inspects a TLS 1.3 server with an ECDSA certificate, headers and a redirect', async () => {
    const headers = { location: '/next', 'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'strict-transport-security': 'max-age=31536000' };
    const result = await probe(await serve('ec', {}, headers, 302));
    expect(get(result.checks, 'TLS version')?.result).toBe('ok');
    expect(get(result.checks, 'Certificate key')?.value).toBe('ECDSA P-256');
    expect(get(result.checks, 'X-Frame-Options')?.result).toBe('ok');
    expect(result.redirect).toMatch(/^https:\/\/localhost:\d+\/next$/);
    expect(renderProbe(result)).toContain('This URL redirects to');
  });

  it('still inspects servers that only speak TLS 1.0', async () => {
    const result = await probe(await serve('rsa', { minVersion: 'TLSv1', maxVersion: 'TLSv1', ciphers: 'DEFAULT:@SECLEVEL=0' }, {}));
    expect(get(result.checks, 'TLS version')).toMatchObject({ value: 'TLS 1.0', result: 'HIGH' });
  });

  it('explains connection problems', async () => {
    const plain = await listen(net.createServer((socket) => void socket.on('error', () => undefined).end('HTTP/1.1 400 Bad Request\r\n\r\n')));
    await expect(probe(plain)).rejects.toThrow('the TLS handshake failed');
    const silent = await listen(net.createServer((socket) => void socket.on('error', () => undefined)));
    await expect(probe(silent, 200)).rejects.toThrow('did not answer in time');
    const closed = net.createServer();
    const url = await listen(closed);
    await new Promise((resolve) => closed.close(resolve));
    servers.pop();
    await expect(probe(url)).rejects.toThrow('refused');
  });
});

describe('report', () => {
  const checks: ProbeCheck[] = [
    { name: 'Key exchange', result: 'unknown', value: 'X25519', advice: 'The server may support hybrid groups, but this Node.js cannot offer them. Run the probe on a newer version to find out.' },
    { name: 'Certificate key', result: 'MEDIUM', value: 'ECDSA P-256' },
    { name: 'Content-Security-Policy', result: 'ok', value: `default-src 'self'; ${'a'.repeat(90)}.example.com` },
  ];
  const render = (level: 0 | 1): string => {
    const before = chalk.level;
    chalk.level = level;
    try {
      return renderProbe({ url: 'https://a.test/', status: 200, redirect: null, handshake: {} as Handshake, headers: {}, checks }, 80);
    } finally {
      chalk.level = before;
    }
  };

  it('looks the same with and without colours, and lines up', () => {
    const plain = render(0);
    expect(stripVTControlCharacters(render(1))).toBe(plain);
    const lines = plain.split('\n');
    for (const line of lines) expect(line.length, line).toBeLessThanOrEqual(80);
    expect(plain.replace(/\s+/g, ' ')).toContain('this Node.js cannot offer them. Run the probe on a newer version');
    expect(plain.replace(/\s/g, '')).toContain(`${'a'.repeat(90)}.example.com`);
    const column = (text: string): number => (lines.find((line) => line.includes(text)) ?? '').indexOf(text);
    expect(new Set(['X25519', 'ECDSA P-256', 'default-src'].map(column)).size).toBe(1);
    expect(plain).toMatch(/\? Unknown +Key exchange[\s\S]*◆ Medium +Certificate key[\s\S]*✓ Good +Content-Security-Policy/);
  });
});

describe('TLS libraries', () => {
  it('knows which ones can offer hybrid groups', () => {
    expect(clientSupportsHybrid('3.5.0')).toBe(true);
    expect(clientSupportsHybrid('3.0.13+quic')).toBe(false);
    // Electron has BoringSSL, which reports this version.
    expect(clientSupportsHybrid('0.0.0')).toBe(true);
  });

  it('asks for old versions in words that the library understands', () => {
    expect(legacyTls('3.0.13')).toEqual({ minVersion: 'TLSv1', ciphers: 'DEFAULT:@SECLEVEL=0' });
    expect(legacyTls('0.0.0')).toEqual({ minVersion: 'TLSv1' });
  });
});
