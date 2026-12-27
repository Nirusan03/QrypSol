import type { RuleMeta } from './catalog.js';

export const IAC_FORMATS = ['Dockerfile', 'Docker Compose', 'Kubernetes', 'Terraform'] as const;
export type IacFormat = (typeof IAC_FORMATS)[number];

/** `iac/` rules run in `qrypsol harden`. */
export const IAC_RULES = {
  'iac/privileged-container': {
    title: 'Privileged container',
    category: 'security',
    severity: 'CRITICAL',
    why: 'A privileged container gets every kernel capability and every device of the host. Whoever breaks into it controls the machine and all other containers on it.',
    fix: [
      'Remove the privileged setting.',
      'If the process needs one kernel feature, drop all capabilities and add back only that one.',
      'For access to a device, pass only that device to the container.',
    ],
    cwe: 'CWE-250',
  },
  'iac/docker-socket': {
    title: 'Container can control the container runtime',
    category: 'security',
    severity: 'CRITICAL',
    why: 'The runtime socket accepts commands from anyone who can open it. A process with access can start a privileged container and take over the host. Mounting it read-only does not help.',
    fix: [
      'Remove the socket mount.',
      'If the tool only reads container metadata, put a filtering proxy such as tecnativa/docker-socket-proxy in front of the socket.',
      'To build images in CI, use rootless BuildKit or Buildah, which need no socket.',
    ],
    cwe: 'CWE-250',
  },
  'iac/hardcoded-secret': {
    title: 'Credential written into deployment config',
    category: 'security',
    severity: 'HIGH',
    why: 'The value is readable by anyone who can see the repository. Values in ENV and ARG also stay in the image history, where docker history shows them to everyone who can pull the image.',
    fix: [
      'Replace the credential at its provider now, because the old value stays in git history and in published images.',
      'Pass the new value at runtime from a secret store, and only by reference in this file.',
      'For secrets that a build needs, use BuildKit secret mounts, which leave nothing in the image.',
    ],
    cwe: 'CWE-798',
  },
  'iac/open-ingress': {
    title: 'Port open to every address',
    category: 'security',
    severity: 'HIGH',
    why: 'The rule accepts connections from any address (0.0.0.0/0 or ::/0). Exposed SSH, RDP and database ports are found by automated scans within minutes and attacked from then on.',
    fix: [
      'Limit the source to the networks that need access, such as your VPN range or another security group.',
      'Reach administration ports through a VPN, a bastion or AWS Session Manager instead of the internet.',
      'Keep only 80 and 443 public, on the load balancer rather than on the instances.',
    ],
    cwe: 'CWE-284',
  },
  'iac/container-root': {
    title: 'Container runs as root',
    category: 'security',
    severity: 'HIGH',
    why: 'Root in the container is the same user ID as root on the host unless user namespaces are set up. A flaw in the application or the runtime then gives an attacker much more than the application needs.',
    fix: [
      'Create a user without privileges in the image and switch to it with USER in the final stage.',
      'Give that user write access only to the folders the process writes to.',
      'Enforce it where the container runs, for example with runAsNonRoot in Kubernetes.',
    ],
    cwe: 'CWE-250',
  },
  'iac/host-network': {
    title: 'Container shares the network of the host',
    category: 'security',
    severity: 'HIGH',
    why: 'The container can reach services that listen on the localhost of the machine, open ports on every interface and, as root, record traffic of other workloads. Kubernetes network policies usually do not apply to it.',
    fix: [
      'Remove the setting and use the normal container network.',
      'Publish only the ports the service needs.',
      'If a network agent really needs it, run that agent in its own namespace with tight access rules.',
    ],
    cwe: 'CWE-668',
  },
  'iac/host-namespace': {
    title: 'Container shares processes or memory with the host',
    category: 'security',
    severity: 'HIGH',
    why: 'With the PID or IPC namespace of the host, a container can see the processes of the machine, read environment variables of processes with the same user, and reach their shared memory.',
    fix: [
      'Remove the setting, so the container only sees its own processes.',
      'To debug a running container, attach to it for a limited time with kubectl debug or docker exec.',
    ],
    cwe: 'CWE-668',
  },
  'iac/dangerous-capability': {
    title: 'Powerful kernel capability added',
    category: 'security',
    severity: 'HIGH',
    why: 'Capabilities such as SYS_ADMIN, SYS_PTRACE, SYS_MODULE and NET_ADMIN are enough to leave a container or to change the network of the host in many setups.',
    fix: [
      'Drop all capabilities, then add back only what the process fails without.',
      'To listen on ports below 1024, NET_BIND_SERVICE is enough. Listening on a high port needs none.',
    ],
    cwe: 'CWE-250',
  },
  'iac/unencrypted-storage': {
    title: 'Storage without encryption at rest',
    category: 'security',
    severity: 'HIGH',
    why: 'Data, snapshots and backups are stored in the clear, or the code does not state how they are encrypted. That often breaks compliance rules such as PCI DSS, and most storage services cannot turn encryption on later without copying the data.',
    fix: [
      'Turn encryption on in the resource itself, so that every environment gets it.',
      'Use your own KMS key where you need control over who can decrypt, or a record of each use.',
      'Existing storage usually has to be copied: take a snapshot, copy it with encryption, and restore from the copy.',
    ],
    cwe: 'CWE-311',
  },
  'iac/public-storage': {
    title: 'Storage bucket is public',
    category: 'security',
    severity: 'HIGH',
    why: 'Anyone on the internet can read the objects, and public buckets are searched for and indexed automatically. This is one of the most common causes of cloud data leaks.',
    fix: [
      'Make the bucket private and block public access for the whole account.',
      'To publish files, serve them through a CDN with origin access control, or with signed URLs that expire.',
    ],
    cwe: 'CWE-732',
  },
  'iac/public-database': {
    title: 'Database has a public address',
    category: 'security',
    severity: 'HIGH',
    why: 'The database gets an address that is reachable from the internet. Only the firewall rules and the password are left to protect it.',
    fix: [
      'Turn public access off and place the database in private subnets.',
      'Connect through the application network, a VPN or a bastion host.',
    ],
    cwe: 'CWE-284',
  },
} as const satisfies Record<string, RuleMeta>;

export type IacRuleId = keyof typeof IAC_RULES;

/** Which file types each rule can check. Decides what the checklist may call passed. */
export const RULE_FORMATS: Record<IacRuleId, readonly IacFormat[]> = {
  'iac/privileged-container': ['Docker Compose', 'Kubernetes', 'Terraform'],
  'iac/docker-socket': ['Docker Compose', 'Kubernetes', 'Terraform'],
  'iac/hardcoded-secret': IAC_FORMATS,
  'iac/open-ingress': ['Docker Compose', 'Kubernetes', 'Terraform'],
  'iac/container-root': IAC_FORMATS,
  'iac/host-network': ['Docker Compose', 'Kubernetes', 'Terraform'],
  'iac/host-namespace': ['Docker Compose', 'Kubernetes', 'Terraform'],
  'iac/dangerous-capability': ['Docker Compose', 'Kubernetes', 'Terraform'],
  'iac/unencrypted-storage': ['Kubernetes', 'Terraform'],
  'iac/public-storage': ['Terraform'],
  'iac/public-database': ['Terraform'],
};
