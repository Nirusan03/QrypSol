import { baseName } from '../filetype.js';
import type { Audit } from './audit.js';
import { isDangerousCapability, isRootUser, isRuntimeSocket } from './containers.js';
import { databaseAt, parsePorts } from './ports.js';
import { dig, entriesOf, find, isTrue, textOf, type YamlNode, type YamlScalar } from './yaml.js';

const COMPOSE_NAME = /^(?:docker-)?compose(?:[._-][\w.-]*)?\.ya?ml$/i;

export function isCompose(path: string, documents: readonly YamlNode[]): boolean {
  if (COMPOSE_NAME.test(baseName(path))) return true;
  const root = documents[0];
  if (find(root, 'apiVersion') || find(root, 'jobs')) return false;
  return entriesOf(dig(root, 'services')).some(({ value }) => find(value, 'image') || find(value, 'build'));
}

/** `${NAME:-value}` puts the value into the file just as `NAME: value` does. */
const FALLBACK = /^\$\{\w{1,100}:?-([^{}$]{1,200})\}$/;

function auditVariables(audit: Audit, node: YamlNode | undefined, example: (name: string) => string): void {
  const check = (name: string, value: string, line: number, start: number, end: number): void => {
    const fallback = FALLBACK.exec(value)?.[1];
    audit.credential(name, fallback ?? value, line, start, end, example(name), { fallback: fallback !== undefined });
  };
  for (const { key, value, line } of audit.entries(node)) {
    if (value.kind === 'scalar') check(key, value.value, line, value.start, value.end);
  }
  for (const item of audit.items(node)) {
    if (item.kind !== 'scalar') continue;
    const equals = item.value.indexOf('=');
    if (equals === -1) continue;
    const start = audit.file.content.indexOf('=', item.start) + 1;
    check(item.value.slice(0, equals), item.value.slice(equals + 1), item.line, start, item.quoted ? item.end - 1 : item.end);
  }
}

/** Splits `[address:]published:container[/protocol]`. Null when the port is not published. */
function publishedPort(text: string): { address: string; published: string; container: string } | null {
  // A variable can contain colons of its own.
  const plain = text.replace(/\$\{[^}]{0,200}\}/g, '0').replace(/\/(?:tcp|udp)$/, '');
  const match = /^(?:(.{0,60}):)?([\d-]{1,11}):([\d-]{1,11})$/.exec(plain);
  return match ? { address: match[1] ?? '', published: match[2] as string, container: match[3] as string } : null;
}

const isEveryAddress = (address: string): boolean => ['', '0.0.0.0', '[::]', '::', '*'].includes(address);

function auditPorts(audit: Audit, service: string, ports: YamlNode | undefined): void {
  for (const item of audit.items(ports)) {
    let port: ReturnType<typeof publishedPort> = null;
    if (item.kind === 'scalar') port = publishedPort(item.value);
    else if (find(item, 'published')) {
      port = { address: textOf(dig(item, 'host_ip')) ?? '', published: textOf(dig(item, 'published')) ?? '', container: textOf(dig(item, 'target')) ?? '' };
    }
    if (!port || !isEveryAddress(port.address)) continue;
    const container = parsePorts(port.container)?.[0] ?? -1;
    const database = databaseAt(container);
    if (!database) continue;
    audit.report('iac/open-ingress', item.line, {
      severity: 'MEDIUM',
      subject: `${database} of ${service} on every interface`,
      example: `services:\n  ${service}:\n    ports:\n      # Other services reach it without a published port. This one is for you only.\n      - "127.0.0.1:${port.published}:${port.container}"`,
    });
  }
}

export function auditCompose(audit: Audit, documents: readonly YamlNode[]): void {
  for (const { key: service, value: body } of documents.flatMap((document) => entriesOf(dig(document, 'services')))) {
    const within = (text: string): string => `services:\n  ${service}:\n${text.replace(/^/gm, '    ')}`;
    const without = (setting: string, instead: string): string => within(`# Remove ${setting}.\n${instead}`);

    const privileged = find(body, 'privileged');
    if (isTrue(privileged?.value)) {
      audit.report('iac/privileged-container', privileged?.line ?? 0, { subject: service, example: without('privileged: true', 'cap_drop: [ALL]\nsecurity_opt: ["no-new-privileges:true"]') });
    }
    const user = find(body, 'user');
    const userName = textOf(user?.value);
    if (user && userName !== undefined && isRootUser(userName)) {
      audit.report('iac/container-root', user.line, { subject: `${service} sets user ${userName}`, example: within('user: "10001:10001"') });
    }
    const network = find(body, 'network_mode');
    if (textOf(network?.value) === 'host') {
      audit.report('iac/host-network', network?.line ?? 0, { subject: service, example: without('network_mode: host', 'ports:\n  - "8080:8080" # only what has to be reachable') });
    }
    for (const setting of ['pid', 'ipc']) {
      const entry = find(body, setting);
      if (textOf(entry?.value) === 'host') audit.report('iac/host-namespace', entry?.line ?? 0, { subject: `${service} sets ${setting}: host`, example: within(`# Remove ${setting}: host.`) });
    }
    for (const item of audit.items(dig(body, 'cap_add'))) {
      const name = textOf(item);
      if (name && isDangerousCapability(name)) {
        audit.report('iac/dangerous-capability', item.line, { subject: `${name} on ${service}`, example: within('cap_drop: [ALL]\ncap_add: [NET_BIND_SERVICE] # only if it listens below port 1024') });
      }
    }
    for (const item of audit.items(dig(body, 'volumes'))) {
      const source: YamlScalar | YamlNode | undefined = item.kind === 'map' ? dig(item, 'source') : item;
      const path = textOf(source)?.split(':')[0];
      if (source && path && isRuntimeSocket(path)) {
        audit.report('iac/docker-socket', source.line, {
          subject: `${path} in ${service}`,
          example: `services:\n  socket-proxy:\n    image: tecnativa/docker-socket-proxy\n    environment: { CONTAINERS: 1 } # read access to this part of the API only\n    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]\n  ${service}:\n    environment: { DOCKER_HOST: "tcp://socket-proxy:2375" }`,
        });
      }
    }
    auditPorts(audit, service, dig(body, 'ports'));
    auditVariables(audit, dig(body, 'environment'), (name) => within(`environment:\n  ${name}: \${${name}:?set it in .env, which stays out of git}`));
    auditVariables(audit, dig(body, 'build', 'args'), (name) => `services:\n  ${service}:\n    build:\n      secrets: [${name.toLowerCase()}]\nsecrets:\n  ${name.toLowerCase()}:\n    environment: ${name}`);
  }
}
