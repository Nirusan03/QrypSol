import type { X509Certificate } from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { VERSION } from '../version.js';
import { normalizeCurve } from './algorithms.js';
import { UserError } from './errors.js';
import type { Severity } from './types.js';

export class ProbeError extends UserError {}

export interface Handshake {
  protocol: string;
  cipher: string;
  /** Negotiated key-exchange group, e.g. `X25519` or `X25519MLKEM768`. Null for static RSA. */
  group: string | null;
  certificate: { type: string; bits?: number; curve?: string; subject: string; issuer: string; validTo: string } | null;
  /** Why the certificate chain is not trusted, or null when it is. */
  trustError: string | null;
}

export interface ProbeCheck {
  name: string;
  value: string;
  /** `ok` passes, `unknown` could not be decided from this machine. */
  result: Severity | 'ok' | 'unknown';
  advice?: string;
}

export interface ProbeResult {
  url: string;
  status: number;
  redirect: string | null;
  handshake: Handshake;
  headers: IncomingHttpHeaders;
  checks: ProbeCheck[];
}

export function parseProbeUrl(input: string): URL {
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `https://${input}`);
  } catch {
    throw new ProbeError(`${input} is not a valid URL. Example: qrypsol probe https://example.com`);
  }
  if (url.protocol !== 'https:') throw new ProbeError(`probe needs an https:// URL, because it inspects TLS. Got ${url.protocol}//`);
  url.username = url.password = '';
  return url;
}

/** What BoringSSL reports, the TLS library of Electron. */
const isBoringSsl = (version: string): boolean => version === '0.0.0';

/** Hybrid ML-KEM groups arrived in OpenSSL 3.5. Without them this client can only negotiate classical groups. */
export function clientSupportsHybrid(version: string = process.versions.openssl): boolean {
  if (isBoringSsl(version)) return true;
  const [major = 0, minor = 0] = version.split('.').map((part) => parseInt(part, 10));
  return major > 3 || (major === 3 && minor >= 5);
}

/** Options that also accept TLS 1.0 and 1.1. BoringSSL has no security levels, and rejects a cipher list that sets one. */
export const legacyTls = (version: string = process.versions.openssl): Pick<tls.ConnectionOptions, 'minVersion' | 'ciphers'> => ({
  // qrypsol-ignore pqc/tls-1.0 offers old versions on purpose, to see if the server accepts them
  minVersion: 'TLSv1',
  ...(isBoringSsl(version) ? {} : { ciphers: 'DEFAULT:@SECLEVEL=0' }),
});

const hostOf = (url: URL): string => url.hostname.replace(/^\[|\]$/g, '');

function connectionOptions(url: URL): tls.ConnectionOptions {
  const host = hostOf(url);
  return {
    host,
    port: Number(url.port || 443),
    ...(net.isIP(host) ? {} : { servername: host }),
    // Broken certificates are something to report, not a reason to stop. No secrets are sent.
    // qrypsol-ignore web/tls-verify-disabled a broken certificate is a result here, and no secrets are sent
    rejectUnauthorized: false,
  };
}

/** Falls back to TLS 1.0 and 1.1 only when a modern handshake fails, so results match what browsers get. */
async function inspectTls(url: URL, timeoutMs: number): Promise<{ handshake: Handshake; legacy: boolean }> {
  try {
    return { handshake: await handshake(connectionOptions(url), timeoutMs), legacy: false };
  } catch (error) {
    if (!/^ERR_SSL|^EPROTO$|^ECONNRESET$/.test((error as NodeJS.ErrnoException).code ?? '')) throw error;
    return { handshake: await handshake({ ...connectionOptions(url), ...legacyTls() }, timeoutMs).catch(() => Promise.reject(error)), legacy: true };
  }
}

function handshake(options: tls.ConnectionOptions, timeoutMs: number): Promise<Handshake> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(options, () => {
      const group = socket.getEphemeralKeyInfo() as { type?: string; name?: string; size?: number } | null;
      resolve({
        protocol: socket.getProtocol() ?? 'unknown',
        cipher: socket.getCipher().standardName ?? socket.getCipher().name,
        group: group?.name ?? (group?.type === 'DH' ? `DH ${group.size ?? ''}`.trim() : null),
        certificate: describeCertificate(socket.getPeerX509Certificate()),
        trustError: socket.authorized ? null : String((socket.authorizationError as unknown as { code?: string } | undefined)?.code ?? socket.authorizationError ?? 'untrusted'),
      });
      socket.end();
    });
    socket.setTimeout(timeoutMs, () => socket.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })));
    socket.once('error', reject);
  });
}

function describeCertificate(certificate: X509Certificate | undefined): Handshake['certificate'] {
  if (!certificate) return null;
  const { asymmetricKeyType, asymmetricKeyDetails: details } = certificate.publicKey;
  const commonName = (name: string): string => /^CN=(.*)$/m.exec(name)?.[1] ?? /^O=(.*)$/m.exec(name)?.[1] ?? name.replace(/\n/g, ', ');
  return {
    type: asymmetricKeyType ?? 'unknown',
    ...(details?.modulusLength ? { bits: details.modulusLength } : {}),
    ...(details?.namedCurve ? { curve: details.namedCurve } : {}),
    subject: commonName(certificate.subject || certificate.subjectAltName || ''),
    issuer: commonName(certificate.issuer),
    validTo: certificate.validTo,
  };
}

function fetchHeaders(url: URL, timeoutMs: number, legacy: boolean): Promise<{ status: number; headers: IncomingHttpHeaders }> {
  return new Promise((resolve, reject) => {
    const request = https.request(
      url,
      {
        method: 'GET',
        headers: { 'user-agent': `qrypsol/${VERSION}`, accept: 'text/html,*/*' },
        // qrypsol-ignore web/tls-verify-disabled a broken certificate is a result here, and no secrets are sent
        rejectUnauthorized: false,
        agent: false,
        timeout: timeoutMs,
        ...(legacy ? legacyTls() : {}),
      },
      (response) => {
        resolve({ status: response.statusCode ?? 0, headers: response.headers });
        response.destroy();
      },
    );
    request.once('timeout', () => request.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })));
    request.once('error', reject);
    request.end();
  });
}

export function evaluateTls(tlsInfo: Handshake, hybridCapable: boolean): ProbeCheck[] {
  const { protocol, cipher, group, certificate, trustError } = tlsInfo;
  const checks: ProbeCheck[] = [];

  if (protocol === 'TLSv1.3') checks.push({ name: 'TLS version', value: 'TLS 1.3', result: 'ok' });
  else {
    checks.push({
      name: 'TLS version',
      value: protocol.replace('TLSv1', 'TLS 1').replace(/^TLS 1$/, 'TLS 1.0'),
      result: protocol === 'TLSv1.2' ? 'MEDIUM' : 'HIGH',
      advice: 'Enable TLS 1.3. Post-quantum key exchange is only available there.',
    });
  }

  if (group && /MLKEM/i.test(group)) checks.push({ name: 'Key exchange', value: group, result: 'ok' });
  else if (!group) {
    checks.push({ name: 'Key exchange', value: 'Static RSA', result: 'HIGH', advice: 'Enable ECDHE or TLS 1.3. Without forward secrecy, one leaked key decrypts all past traffic.' });
  } else if (protocol === 'TLSv1.3' && !hybridCapable) {
    checks.push({
      name: 'Key exchange',
      value: group,
      result: 'unknown',
      advice: `The server may support hybrid groups, but this Node.js cannot offer them (OpenSSL ${process.versions.openssl}). Run the probe on Node.js 24.7 or later to find out.`,
    });
  } else {
    checks.push({ name: 'Key exchange', value: group, result: 'MEDIUM', advice: 'Offer X25519MLKEM768 first. Traffic recorded today can be decrypted later.' });
  }

  const weak = /_(RC4|3DES|DES|NULL|EXPORT|MD5|anon)_|_(NULL|MD5)$/i.test(cipher);
  const cbc = /_CBC_/.test(cipher);
  checks.push({
    name: 'Cipher suite',
    value: cipher,
    result: weak ? 'HIGH' : cbc ? 'LOW' : 'ok',
    ...(weak || cbc ? { advice: 'Use AES-GCM or ChaCha20-Poly1305 suites only.' } : {}),
  });

  if (certificate) {
    const { type, bits, curve } = certificate;
    const postQuantum = /^(ml-dsa|slh-dsa)/i.test(type);
    const size = bits ? ` ${bits}` : curve ? ` ${normalizeCurve(curve)}` : '';
    const short = type.startsWith('rsa') && (bits ?? 2048) < 2048;
    checks.push({
      name: 'Certificate key',
      value: `${type === 'ec' ? 'ECDSA' : type.toUpperCase()}${size}`,
      result: postQuantum ? 'ok' : short ? 'HIGH' : 'MEDIUM',
      ...(postQuantum
        ? {}
        : {
            advice: short
              ? 'Replace this certificate now. RSA keys below 2048 bits are weak against classical attacks.'
              : 'Classical algorithm. Automate renewal, so you can switch to ML-DSA when your CA offers it. This is less urgent than key exchange.',
          }),
    });
  }
  checks.push(
    trustError
      ? { name: 'Certificate trust', value: trustError, result: 'HIGH', advice: 'Browsers will warn about this certificate. Check its expiry, host name and chain.' }
      : { name: 'Certificate trust', value: `Issued by ${certificate?.issuer ?? 'unknown'}`, result: 'ok' },
  );
  return checks;
}

export function evaluateHeaders(headers: IncomingHttpHeaders): ProbeCheck[] {
  const value = (name: string): string | undefined => {
    const raw = headers[name];
    return Array.isArray(raw) ? raw.join(', ') : raw;
  };
  const csp = value('content-security-policy');
  const hsts = value('strict-transport-security');
  const check = (name: string, found: string | undefined, result: Severity, advice: string): ProbeCheck =>
    found ? { name, value: found, result: 'ok' } : { name, value: 'Missing', result, advice };

  const checks = [
    check('Strict-Transport-Security', hsts, 'MEDIUM', 'Add: max-age=31536000; includeSubDomains'),
    check('Content-Security-Policy', csp, 'MEDIUM', "Start with default-src 'self' in report-only mode, then enforce it."),
    check('X-Content-Type-Options', value('x-content-type-options'), 'LOW', 'Add: nosniff'),
    /frame-ancestors/i.test(csp ?? '')
      ? { name: 'X-Frame-Options', value: 'Covered by CSP frame-ancestors', result: 'ok' as const }
      : check('X-Frame-Options', value('x-frame-options'), 'LOW', "Add DENY, or a CSP with frame-ancestors 'none'."),
  ];
  if (hsts && /max-age\s*=\s*"?0\b/i.test(hsts)) {
    checks[0] = { name: 'Strict-Transport-Security', value: hsts, result: 'MEDIUM', advice: 'max-age=0 turns HSTS off. Use max-age=31536000.' };
  }
  return checks;
}

const NETWORK_ERRORS: Record<string, string> = {
  ENOTFOUND: 'the host name does not exist',
  EAI_AGAIN: 'the host name could not be looked up',
  ECONNREFUSED: 'the connection was refused',
  ECONNRESET: 'the server closed the connection',
  EHOSTUNREACH: 'the host cannot be reached',
  ENETUNREACH: 'the network cannot be reached',
  ETIMEDOUT: 'the server did not answer in time',
  EPROTO: 'the TLS handshake failed',
};

export async function probe(input: string, timeoutMs = 10_000): Promise<ProbeResult> {
  const url = parseProbeUrl(input);
  try {
    const { handshake: tlsInfo, legacy } = await inspectTls(url, timeoutMs);
    const { status, headers } = await fetchHeaders(url, timeoutMs, legacy);
    const location = headers.location && status >= 300 && status < 400 ? new URL(headers.location, url).href : null;
    return {
      url: url.href,
      status,
      redirect: location,
      handshake: tlsInfo,
      headers,
      checks: [...evaluateTls(tlsInfo, clientSupportsHybrid()), ...evaluateHeaders(headers)],
    };
  } catch (error) {
    const { code = '', message } = error as NodeJS.ErrnoException;
    const reason = NETWORK_ERRORS[code] ?? (code.startsWith('ERR_SSL') ? `the TLS handshake failed (${code})` : message);
    throw new ProbeError(`Could not probe ${url.host}: ${reason}.`);
  }
}
