import type { Audit } from './audit.js';
import { isDangerousCapability, isRuntimeSocket } from './containers.js';
import { ALL_PORTS, parsePorts, rateExposure } from './ports.js';
import { dig, find, isTrue, itemsOf, TEMPLATE, textOf, walk, type YamlEntry, type YamlNode } from './yaml.js';

const isObject = (node: YamlNode | undefined): boolean => Boolean(find(node, 'apiVersion') && find(node, 'kind'));

/** The objects of a manifest. A `List` stands for its items. */
function objectsIn(documents: readonly YamlNode[]): YamlNode[] {
  return documents.filter(isObject).flatMap((document) => (textOf(dig(document, 'kind')) === 'List' ? itemsOf(dig(document, 'items')).filter(isObject) : [document]));
}

export const isKubernetes = (documents: readonly YamlNode[]): boolean => documents.some(isObject);

const isTemplated = (node: YamlNode | undefined): boolean => node?.kind === 'scalar' && (node.value === '' || node.value.includes(TEMPLATE));
const isEveryAddress = (cidr: string | undefined): boolean => cidr === '0.0.0.0/0' || cidr === '::/0';

const NON_ROOT = 'securityContext:\n  runAsNonRoot: true\n  runAsUser: 10001\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: ["ALL"]';
const inContainer = (name: string, text: string): string => `containers:\n  - name: ${name}\n${text.replace(/^/gm, '    ')}`;

/** Works out which user a container starts as. The settings of the container win over those of the pod. */
function auditUser(audit: Audit, name: string, container: YamlNode, pod: YamlNode): void {
  const contexts = [find(container, 'securityContext'), find(pod, 'securityContext')];
  // A Helm chart usually fills the whole block in from its values.
  if (contexts.some((entry) => entry && isTemplated(entry.value))) return;
  const setting = (key: string): YamlEntry | undefined => contexts.map((entry) => find(entry?.value, key)).find(Boolean);
  const nonRoot = setting('runAsNonRoot');
  const user = setting('runAsUser');
  // Kubernetes refuses to start a container that has runAsNonRoot and user 0.
  if (isTrue(nonRoot?.value) || isTemplated(nonRoot?.value) || isTemplated(user?.value)) return;
  const example = inContainer(name, NON_ROOT);
  if (user) {
    if (textOf(user.value) === '0') audit.report('iac/container-root', user.line, { subject: `${name} sets runAsUser: 0`, example });
  } else if (find(container, 'image')) {
    audit.report('iac/container-root', container.line, { severity: 'MEDIUM', subject: `${name} may run as root, runAsNonRoot is not set`, example });
  }
}

function auditContainer(audit: Audit, container: YamlNode, pod: YamlNode): void {
  const name = textOf(dig(container, 'name')) ?? 'app';
  const privileged = find(dig(container, 'securityContext'), 'privileged');
  if (isTrue(privileged?.value)) audit.report('iac/privileged-container', privileged?.line ?? 0, { subject: name, example: inContainer(name, NON_ROOT) });
  for (const item of audit.items(dig(container, 'securityContext', 'capabilities', 'add'))) {
    const capability = textOf(item);
    if (capability && isDangerousCapability(capability)) {
      audit.report('iac/dangerous-capability', item.line, { subject: `${capability} on ${name}`, example: inContainer(name, 'securityContext:\n  capabilities:\n    drop: ["ALL"]\n    add: ["NET_BIND_SERVICE"] # only if it listens below port 1024') });
    }
  }
  auditUser(audit, name, container, pod);
  for (const item of audit.items(dig(container, 'env'))) {
    const variable = textOf(dig(item, 'name'));
    const entry = find(item, 'value');
    if (!variable || entry?.value.kind !== 'scalar') continue;
    const { value, line, start, end } = entry.value;
    const key = variable.toLowerCase().replaceAll('_', '-');
    audit.credential(variable, value, line, start, end, inContainer(name, `env:\n  - name: ${variable}\n    valueFrom:\n      secretKeyRef: { name: ${name}-secrets, key: ${key} }`));
  }
}

function auditPod(audit: Audit, pod: YamlNode): void {
  for (const [setting, rule] of [['hostNetwork', 'iac/host-network'], ['hostPID', 'iac/host-namespace'], ['hostIPC', 'iac/host-namespace']] as const) {
    const entry = find(pod, setting);
    if (isTrue(entry?.value)) audit.report(rule, entry?.line ?? 0, { subject: `${setting}: true`, example: `spec:\n  ${setting}: false # or remove the line` });
  }
  for (const volume of audit.items(dig(pod, 'volumes'))) {
    const path = dig(volume, 'hostPath', 'path');
    const text = textOf(path);
    if (path && text && isRuntimeSocket(text)) {
      audit.report('iac/docker-socket', path.line, { subject: text, example: `# Remove the volume "${textOf(dig(volume, 'name')) ?? ''}" and its volumeMounts entry.\n# To read metadata about pods, use the Kubernetes API with a service account instead.` });
    }
  }
  for (const list of ['initContainers', 'containers', 'ephemeralContainers']) {
    for (const container of audit.items(dig(pod, list))) if (container.kind === 'map') auditContainer(audit, container, pod);
  }
}

/** Values in a Secret are only base64 encoded. One finding covers the object. */
function auditSecret(audit: Audit, object: YamlNode): void {
  const entries = ['data', 'stringData'].flatMap((key) => audit.entries(dig(object, key)));
  const literal = entries.filter(({ value }) => value.kind === 'scalar' && !isTemplated(value) && !/^<[^>]*>$|^\$\{|^\$\(/.test(value.value));
  for (const { value } of literal) if (value.kind === 'scalar') audit.hide(value.start, value.end);
  const first = literal[0];
  if (!first) return;
  const name = textOf(dig(object, 'metadata', 'name')) ?? 'app';
  const keys = literal.map(({ key }) => key);
  audit.report('iac/hardcoded-secret', first.line, {
    subject: `Secret ${name}: ${keys.slice(0, 4).join(', ')}${keys.length > 4 ? ` and ${keys.length - 4} more` : ''}`,
    example: `# Base64 is not encryption. Keep the values in a secret store and commit only the reference:\napiVersion: external-secrets.io/v1\nkind: ExternalSecret\nmetadata:\n  name: ${name}\nspec:\n  secretStoreRef: { name: SECRET_STORE, kind: ClusterSecretStore }\n  data:\n    - secretKey: ${first.key}\n      remoteRef: { key: ${name}/${first.key} }`,
  });
}

export function auditKubernetes(audit: Audit, documents: readonly YamlNode[]): void {
  const objects = objectsIn(documents);
  for (const object of objects) {
    const kind = textOf(dig(object, 'kind'));
    const name = textOf(dig(object, 'metadata', 'name')) ?? 'app';
    if (kind === 'Secret') auditSecret(audit, object);
    else if (kind === 'ConfigMap') {
      for (const { key, value, line } of audit.entries(dig(object, 'data'))) {
        if (value.kind === 'scalar') audit.credential(key, value.value, line, value.start, value.end, `# Move ${key} from the ConfigMap ${name} to a Secret that a secret store fills in, and read it with:\nenv:\n  - name: ${key}\n    valueFrom:\n      secretKeyRef: { name: ${name}-secrets, key: ${key} }`);
      }
    } else if (kind === 'NetworkPolicy') {
      for (const rule of audit.items(dig(object, 'spec', 'ingress'))) {
        const ports = itemsOf(dig(rule, 'ports')).map((port) => parsePorts(textOf(dig(port, 'port')) ?? ''));
        for (const source of audit.items(dig(rule, 'from'))) {
          const cidr = dig(source, 'ipBlock', 'cidr');
          if (!cidr || !isEveryAddress(textOf(cidr))) continue;
          const { severity, subject } = rateExposure(ports.length > 0 ? ports : [ALL_PORTS]);
          // The policy filters traffic inside the cluster. It does not expose the pod by itself.
          audit.report('iac/open-ingress', cidr.line, { severity: severity === 'CRITICAL' ? 'HIGH' : severity, subject: `${name}: ${subject}`, example: 'ingress:\n  - from:\n      - namespaceSelector:\n          matchLabels: { kubernetes.io/metadata.name: ingress-nginx } # the namespace that may connect' });
        }
      }
    } else if (kind === 'Service') {
      for (const range of audit.items(dig(object, 'spec', 'loadBalancerSourceRanges'))) {
        if (!isEveryAddress(textOf(range))) continue;
        const ports = itemsOf(dig(object, 'spec', 'ports')).map((port) => parsePorts(textOf(dig(port, 'port')) ?? ''));
        const { severity, subject } = rateExposure(ports);
        audit.report('iac/open-ingress', range.line, { severity, subject: `${name}: ${subject}`, example: 'spec:\n  loadBalancerSourceRanges:\n    - 203.0.113.0/24 # your office or VPN range' });
      }
    } else if (kind === 'StorageClass') {
      const encrypted = find(dig(object, 'parameters'), 'encrypted');
      if (textOf(encrypted?.value)?.toLowerCase() === 'false') audit.report('iac/unencrypted-storage', encrypted?.line ?? 0, { subject: `StorageClass ${name}`, example: 'parameters:\n  encrypted: "true"' });
    }
  }
  walk(objects, (node) => {
    if (node.kind === 'map' && find(node, 'containers')?.value.kind === 'seq') auditPod(audit, node);
  });
}
