import type { Severity } from '../types.js';

const DATABASES: Record<number, string> = {
  1433: 'SQL Server',
  1521: 'Oracle',
  3306: 'MySQL',
  5432: 'PostgreSQL',
  5984: 'CouchDB',
  6379: 'Redis',
  9042: 'Cassandra',
  9200: 'Elasticsearch',
  11211: 'Memcached',
  27017: 'MongoDB',
};
const ADMINISTRATION: Record<number, string> = {
  22: 'SSH',
  23: 'Telnet',
  445: 'SMB',
  2375: 'Docker API',
  2379: 'etcd',
  3389: 'RDP',
  5900: 'VNC',
  5985: 'WinRM',
  10250: 'kubelet',
};
const SENSITIVE = Object.entries({ ...DATABASES, ...ADMINISTRATION }).map(([port, name]) => [Number(port), name] as const);
const WEB_PORTS = new Set([80, 443]);

export type PortRange = readonly [from: number, to: number];
export const ALL_PORTS: PortRange = [0, 65535];

export const databaseAt = (port: number): string | undefined => DATABASES[port];

/** `443`, `20-25` or `*`. Null when the text is something else, such as a variable. */
export function parsePorts(text: string): PortRange | null {
  if (text === '*') return ALL_PORTS;
  const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(text.trim());
  return match ? [Number(match[1]), Number(match[2] ?? match[1])] : null;
}

/** Rates a rule that lets everyone in. A null range is a port that the file does not tell. */
export function rateExposure(ranges: readonly (PortRange | null)[]): { severity: Severity; subject: string } {
  const known = ranges.filter((range) => range !== null);
  if (known.some(([from, to]) => to - from > 60_000)) return { severity: 'CRITICAL', subject: 'all ports' };
  const exposed = SENSITIVE.filter(([port]) => known.some(([from, to]) => from <= port && port <= to));
  if (exposed.length > 0) {
    const names = exposed.slice(0, 3).map(([port, name]) => `${port} ${name}`);
    return { severity: 'CRITICAL', subject: `port ${names.join(', ')}` };
  }
  if (known.length === 0 || known.length < ranges.length) return { severity: 'HIGH', subject: 'port set elsewhere' };
  const names = known.slice(0, 3).map(([from, to]) => (from === to ? String(from) : `${from}-${to}`));
  const isWeb = known.every(([from, to]) => from === to && WEB_PORTS.has(from));
  return { severity: isWeb ? 'LOW' : 'HIGH', subject: `port ${names.join(', ')}` };
}
