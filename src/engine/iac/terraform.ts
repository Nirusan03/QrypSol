import type { SourceFile } from '../types.js';
import { Audit, isCredentialName } from './audit.js';
import { isDangerousCapability, isRootUser, isRuntimeSocket } from './containers.js';
import { blocksOf, entryOf, type HclBlock, type HclEntry, type HclValue, parseHcl, visitEntries } from './hcl.js';
import { ALL_PORTS, parsePorts, type PortRange, rateExposure } from './ports.js';

const EVERY_ADDRESS = new Set(['0.0.0.0/0', '::/0']);
const EVERY_ADDRESS_AZURE = new Set(['*', '0.0.0.0/0', '::/0', 'internet', 'any']);
const PRIVATE_RANGE = '"10.0.0.0/8"] # your VPN or office range';

/** Storage that stays unencrypted unless this attribute is true. Aurora and Valkey encrypt by default. */
const NEEDS_ENCRYPTION: Record<string, string> = {
  aws_ebs_volume: 'encrypted',
  aws_db_instance: 'storage_encrypted',
  aws_efs_file_system: 'encrypted',
  aws_elasticache_replication_group: 'at_rest_encryption_enabled',
};
/** These copy the encryption setting of their source. */
const COPIED_FROM = ['replicate_source_db', 'snapshot_identifier', 'snapshot_id', 'snapshot_name', 'snapshot_arns', 'global_replication_group_id', 'restore_to_point_in_time'];
/** Attributes that turn encryption off, on any other resource. */
const ENCRYPTION_SWITCHES = new Set(['encrypted', 'storage_encrypted', 'at_rest_encryption_enabled', 'sqs_managed_sse_enabled']);

/** All Terraform files of one folder. Terraform reads them as one module, so settings can sit in another file. */
export class TerraformModule {
  private readonly files: { audit: Audit; root: HclBlock }[] = [];
  private readonly values = new Map<string, HclValue>();

  add(file: SourceFile): void {
    this.files.push({ audit: new Audit(file), root: parseHcl(file.content) });
  }

  run(): Audit[] {
    this.readVariables();
    const blocks = this.files.flatMap(({ audit, root }) => root.blocks.map((block) => ({ audit, block })));
    const encrypted = this.encryptedBuckets(blocks.map(({ block }) => block));
    for (const { audit, root } of this.files) this.credentials(audit, root);
    for (const { audit, block } of blocks) {
      if (block.type !== 'resource' && block.type !== 'module') continue;
      this.containers(audit, block);
      if (block.type !== 'resource') continue;
      this.ingress(audit, block);
      this.storage(audit, block, encrypted);
      this.exposure(audit, block);
    }
    return this.files.map(({ audit }) => audit);
  }

  private readVariables(): void {
    for (const { root } of this.files) {
      for (const block of root.blocks) {
        const value = entryOf(block.entries, 'default')?.value;
        if (block.type === 'variable' && block.labels[0] && value) this.values.set(`var.${block.labels[0]}`, value);
        if (block.type === 'locals') for (const entry of block.entries) this.values.set(`local.${entry.key}`, entry.value);
      }
    }
    // Terraform loads these files by itself, and they win over the defaults.
    for (const { audit, root } of this.files) {
      if (/(?:^|\/)terraform\.tfvars$|\.auto\.tfvars$/.test(audit.file.path)) for (const entry of root.entries) this.values.set(`var.${entry.key}`, entry.value);
    }
  }

  private resolve(value: HclValue | undefined): HclValue | undefined {
    let current = value;
    for (let hops = 0; hops < 5 && current?.kind === 'expression'; hops++) {
      const next = this.values.get(current.text);
      if (!next) break;
      current = next;
    }
    return current;
  }

  /** The literal text of a value, or undefined when only Terraform knows it. */
  private text(value: HclValue | undefined): string | undefined {
    const resolved = this.resolve(value);
    return resolved?.kind === 'literal' ? resolved.value : undefined;
  }

  /** The literals in a list. A single value counts as a list of one. */
  private texts(value: HclValue | undefined, depth = 0): string[] {
    const resolved = this.resolve(value);
    if (resolved?.kind === 'literal') return [resolved.value];
    return resolved?.kind === 'list' && depth < 4 ? resolved.items.flatMap((item) => this.texts(item, depth + 1)) : [];
  }

  /** `from_port` and `to_port`. Null when the ports depend on a variable. */
  private awsPorts(entries: readonly HclEntry[], protocol: string | undefined): PortRange | null {
    if (protocol === '-1' || protocol === 'all') return ALL_PORTS;
    const from = Number(this.text(entryOf(entries, 'from_port')?.value) ?? NaN);
    const to = Number(this.text(entryOf(entries, 'to_port')?.value) ?? NaN);
    return Number.isInteger(from) && Number.isInteger(to) ? [from, to] : null;
  }

  private awsRule(audit: Audit, name: string, entries: readonly HclEntry[], sources: readonly string[], example: (ports: string) => string): void {
    const protocol = this.text((entryOf(entries, 'protocol') ?? entryOf(entries, 'ip_protocol'))?.value)?.toLowerCase();
    if (protocol?.startsWith('icmp')) return;
    const open = sources.map((source) => entryOf(entries, source)).find((entry) => this.texts(entry?.value).some((cidr) => EVERY_ADDRESS.has(cidr)));
    if (!open) return;
    const range = this.awsPorts(entries, protocol);
    const { severity, subject } = rateExposure([range]);
    const isWeb = severity === 'LOW';
    const ports = range && range !== ALL_PORTS ? `from_port   = ${range[0]}\nto_port     = ${range[1]}\nprotocol    = "tcp"` : 'from_port   = 443 # one port per rule\nto_port     = 443\nprotocol    = "tcp"';
    audit.report('iac/open-ingress', open.line, { severity, subject: `${name}: ${subject}`, example: isWeb ? `# A public website needs this rule, but only on its load balancer.\n${example(ports)}`.replace(/cidr_(?:blocks|ipv4) *= .*/, 'security_groups = [aws_security_group.load_balancer.id] # for the instances behind it') : example(ports) });
  }

  private ingress(audit: Audit, block: HclBlock): void {
    const [type = '', label = ''] = block.labels;
    const name = `${type}.${label}`;
    const resource = (body: string): string => `resource "${type}" "${label}" {\n${body.replace(/^/gm, '  ')}\n}`;
    if (type === 'aws_security_group' || type === 'aws_default_security_group') {
      const listed = this.resolve(entryOf(block.entries, 'ingress')?.value);
      const rules = [
        ...blocksOf(block, 'ingress').map(({ entries }) => entries),
        ...(listed?.kind === 'list' ? listed.items.flatMap((item) => (item.kind === 'object' ? [item.entries] : [])) : []),
      ];
      for (const rule of rules) this.awsRule(audit, name, rule, ['cidr_blocks', 'ipv6_cidr_blocks'], (ports) => resource(`ingress {\n${ports.replace(/^/gm, '  ')}\n  cidr_blocks = [${PRIVATE_RANGE}\n}`));
    } else if (type === 'aws_security_group_rule' && this.text(entryOf(block.entries, 'type')?.value) !== 'egress') {
      this.awsRule(audit, name, block.entries, ['cidr_blocks', 'ipv6_cidr_blocks'], (ports) => resource(`type        = "ingress"\n${ports}\ncidr_blocks = [${PRIVATE_RANGE}`));
    } else if (type === 'aws_vpc_security_group_ingress_rule') {
      this.awsRule(audit, name, block.entries, ['cidr_ipv4', 'cidr_ipv6'], (ports) => resource(`${ports.replace('protocol   ', 'ip_protocol')}\ncidr_ipv4   = ${PRIVATE_RANGE.replace(']', '')}`));
    } else if (type === 'google_compute_firewall') {
      this.googleFirewall(audit, block, name, resource);
    } else if (type === 'google_sql_database_instance') {
      for (const settings of blocksOf(block, 'settings')) {
        for (const network of blocksOf(settings, 'ip_configuration').flatMap((ip) => blocksOf(ip, 'authorized_networks'))) {
          const value = entryOf(network.entries, 'value');
          if (value && EVERY_ADDRESS.has(this.text(value.value) ?? '')) {
            audit.report('iac/open-ingress', value.line, { severity: 'CRITICAL', subject: `${name}: database`, example: resource('settings {\n  ip_configuration {\n    ipv4_enabled    = false\n    private_network = google_compute_network.main.id\n  }\n}') });
          }
        }
      }
    } else if (type === 'azurerm_network_security_rule') {
      this.azureRule(audit, block.entries, name, resource);
    } else if (type === 'azurerm_network_security_group') {
      for (const rule of blocksOf(block, 'security_rule')) this.azureRule(audit, rule.entries, name, (body) => resource(`security_rule {\n${body.replace(/^/gm, '  ')}\n}`));
    }
  }

  private googleFirewall(audit: Audit, block: HclBlock, name: string, resource: (body: string) => string): void {
    const text = (key: string): string | undefined => this.text(entryOf(block.entries, key)?.value);
    const source = entryOf(block.entries, 'source_ranges');
    if (text('direction')?.toUpperCase() === 'EGRESS' || text('disabled') === 'true' || !source) return;
    if (!this.texts(source.value).some((cidr) => EVERY_ADDRESS.has(cidr))) return;
    const ranges = blocksOf(block, 'allow').flatMap((allow): (PortRange | null)[] => {
      if (/^(?:icmp|1|58)$/i.test(this.text(entryOf(allow.entries, 'protocol')?.value) ?? '')) return [];
      const ports = entryOf(allow.entries, 'ports');
      if (!ports) return [ALL_PORTS];
      const known = this.texts(ports.value).map(parsePorts);
      return known.length > 0 ? known : [null];
    });
    if (ranges.length === 0) return;
    const { severity, subject } = rateExposure(ranges);
    audit.report('iac/open-ingress', source.line, { severity, subject: `${name}: ${subject}`, example: resource('source_ranges = ["35.235.240.0/20"] # Identity-Aware Proxy, for SSH without a public port') });
  }

  private azureRule(audit: Audit, entries: readonly HclEntry[], name: string, resource: (body: string) => string): void {
    const text = (key: string): string => this.text(entryOf(entries, key)?.value)?.toLowerCase() ?? '';
    if (text('access') !== 'allow' || text('direction') !== 'inbound' || text('protocol') === 'icmp') return;
    const source = ['source_address_prefix', 'source_address_prefixes'].map((key) => entryOf(entries, key)).find((entry) => this.texts(entry?.value).some((prefix) => EVERY_ADDRESS_AZURE.has(prefix.toLowerCase())));
    if (!source) return;
    const ports = ['destination_port_range', 'destination_port_ranges'].flatMap((key) => this.texts(entryOf(entries, key)?.value)).map(parsePorts);
    const { severity, subject } = rateExposure(ports);
    audit.report('iac/open-ingress', source.line, { severity, subject: `${name}: ${subject}`, example: resource('source_address_prefix = "10.0.0.0/8" # your VPN or office range') });
  }

  /** Names of the buckets that have an encryption resource. Null when one of them cannot be matched to a bucket. */
  private encryptedBuckets(blocks: readonly HclBlock[]): Set<string> | null {
    const names = new Set<string>();
    for (const block of blocks) {
      if (block.type !== 'resource' || block.labels[0] !== 'aws_s3_bucket_server_side_encryption_configuration') continue;
      const bucket = this.resolve(entryOf(block.entries, 'bucket')?.value);
      const label = bucket?.kind === 'expression' ? /\baws_s3_bucket\.([\w-]+)/.exec(bucket.text)?.[1] : undefined;
      if (label) names.add(label);
      else if (bucket?.kind === 'literal') names.add(`name:${bucket.value}`);
      else return null;
    }
    return names;
  }

  private storage(audit: Audit, block: HclBlock, encrypted: ReadonlySet<string> | null): void {
    const [type = '', label = ''] = block.labels;
    const name = `${type}.${label}`;
    if (type === 'aws_s3_bucket') {
      const bucket = this.text(entryOf(block.entries, 'bucket')?.value);
      if (!encrypted || encrypted.has(label) || (bucket && encrypted.has(`name:${bucket}`)) || blocksOf(block, 'server_side_encryption_configuration').length > 0) return;
      audit.report('iac/unencrypted-storage', block.line, {
        severity: 'MEDIUM',
        subject: `${name} relies on the S3 default (SSE-S3)`,
        example: `resource "aws_s3_bucket_server_side_encryption_configuration" "${label}" {\n  bucket = aws_s3_bucket.${label}.id\n  rule {\n    apply_server_side_encryption_by_default {\n      sse_algorithm = "aws:kms"\n    }\n    bucket_key_enabled = true\n  }\n}`,
      });
      return;
    }
    const example = (attribute: string): string => `resource "${type}" "${label}" {\n  ${attribute} = true\n}`;
    const attribute = NEEDS_ENCRYPTION[type];
    if (attribute && !entryOf(block.entries, attribute)) {
      const engine = this.text(entryOf(block.entries, 'engine')?.value) ?? '';
      const copied = COPIED_FROM.some((key) => entryOf(block.entries, key) || blocksOf(block, key).length > 0);
      if (!copied && !/^(?:aurora|valkey)/.test(engine)) audit.report('iac/unencrypted-storage', block.line, { subject: `${name} does not set ${attribute}`, example: example(attribute) });
    }
    const isAurora = /^aurora/.test(this.text(entryOf(block.entries, 'engine')?.value) ?? 'aurora') && type.startsWith('aws_rds_cluster');
    visitEntries(block, ({ key, value, line }, path) => {
      const off = (ENCRYPTION_SWITCHES.has(key) && this.text(value) === 'false' && !isAurora) || (type === 'aws_kinesis_stream' && key === 'encryption_type' && this.text(value) === 'NONE');
      if (!off) return;
      const setting = key === 'encryption_type' ? 'encryption_type = "KMS"\nkms_key_id      = "alias/aws/kinesis"' : `${key} = true`;
      const body = path.reduceRight((inner, block_) => `${block_} {\n${inner.replace(/^/gm, '  ')}\n}`, setting);
      audit.report('iac/unencrypted-storage', line, { subject: `${name} sets ${key} to ${this.text(value)}`, example: `resource "${type}" "${label}" {\n${body.replace(/^/gm, '  ')}\n}` });
    });
  }

  private exposure(audit: Audit, block: HclBlock): void {
    const [type = '', label = ''] = block.labels;
    const name = `${type}.${label}`;
    if (type === 'aws_s3_bucket' || type === 'aws_s3_bucket_acl') {
      const acl = entryOf(block.entries, 'acl');
      const value = this.text(acl?.value);
      if (acl && value && ['public-read', 'public-read-write', 'authenticated-read'].includes(value)) {
        const bucket = type === 'aws_s3_bucket' ? label : (/\baws_s3_bucket\.([\w-]+)/.exec(this.expressionText(entryOf(block.entries, 'bucket')))?.[1] ?? label);
        audit.report('iac/public-storage', acl.line, { severity: value === 'public-read-write' ? 'CRITICAL' : 'HIGH', subject: `${name} uses ${value}`, example: blockPublicAccess(bucket) });
      }
    } else if (type === 'aws_s3_bucket_public_access_block' || type === 'aws_s3_account_public_access_block') {
      for (const { key, value, line } of block.entries) {
        if (/^(?:block_public_|ignore_public_|restrict_public_)/.test(key) && this.text(value) === 'false') {
          audit.report('iac/public-storage', line, { subject: `${name} sets ${key} to false`, example: `resource "${type}" "${label}" {\n  ${key} = true\n}` });
        }
      }
    } else if (/^google_storage_bucket_(?:iam|access_control|acl)/.test(type)) {
      for (const entry of block.entries) {
        const everyone = this.texts(entry.value).find((member) => member === 'allUsers' || member === 'allAuthenticatedUsers');
        if (everyone) audit.report('iac/public-storage', entry.line, { subject: `${name} grants access to ${everyone}`, example: `resource "${type}" "${label}" {\n  member = "serviceAccount:APP@PROJECT.iam.gserviceaccount.com"\n}` });
      }
    } else if (type === 'azurerm_storage_account' || type === 'azurerm_storage_container') {
      const open = entryOf(block.entries, 'allow_nested_items_to_be_public') ?? entryOf(block.entries, 'container_access_type');
      const value = this.text(open?.value);
      if (open && (value === 'true' || value === 'blob' || value === 'container')) {
        audit.report('iac/public-storage', open.line, { subject: `${name} sets ${open.key} to ${value}`, example: `resource "${type}" "${label}" {\n  ${open.key} = ${value === 'true' ? 'false' : '"private"'}\n}` });
      }
    }
    const open = entryOf(block.entries, 'publicly_accessible');
    if (open && this.text(open.value) === 'true') {
      audit.report('iac/public-database', open.line, { subject: name, example: `resource "${type}" "${label}" {\n  publicly_accessible  = false\n  db_subnet_group_name = aws_db_subnet_group.private.name\n}` });
    }
  }

  private expressionText(entry: HclEntry | undefined): string {
    return entry?.value.kind === 'expression' ? entry.value.text : '';
  }

  /** Container settings in ECS task definitions, docker_container and the Kubernetes provider. */
  private containers(audit: Audit, block: HclBlock): void {
    const [type = '', label = ''] = block.labels;
    const name = block.type === 'module' ? `module.${type}` : `${type}.${label}`;
    if (!/container|ecs_task|kubernetes|batch_job/.test(type)) return;
    visitEntries(block, ({ key, value, line }, path) => {
      const setting = this.text(value);
      const snake = key.replace(/([a-z])([A-Z])/g, '$1_$2').toLowerCase();
      const remove = { subject: `${name} sets ${key}`, example: `# Remove ${key} from ${name}.` };
      if (snake === 'privileged' && setting === 'true') audit.report('iac/privileged-container', line, remove);
      else if ((snake === 'network_mode' && setting === 'host') || (snake === 'host_network' && setting === 'true')) {
        audit.report('iac/host-network', line, { ...remove, example: snake === 'network_mode' ? 'network_mode = "awsvpc" # or "bridge" outside of ECS' : `# Remove ${key} from ${name}.` });
      } else if ((/^(?:pid|ipc)_mode$/.test(snake) && setting === 'host') || (/^host_(?:pid|ipc)$/.test(snake) && setting === 'true')) audit.report('iac/host-namespace', line, remove);
      else if (snake === 'run_as_user' && setting === '0') audit.report('iac/container-root', line, { subject: `${name} sets ${key} to 0`, example: 'run_as_user     = 10001\nrun_as_non_root = true' });
      else if (snake === 'user' && setting && isRootUser(setting) && (path.includes('container_definitions') || type === 'docker_container')) {
        audit.report('iac/container-root', line, { subject: `${name} sets user ${setting}`, example: 'user = "10001:10001"' });
      } else if (/^(?:host_path|source_path|source|path)$/.test(snake) && setting && isRuntimeSocket(setting)) audit.report('iac/docker-socket', line, { subject: `${setting} in ${name}`, example: `# Remove this volume from ${name}.` });
      else if (snake === 'add' && path.some((part) => /^capabilities$/i.test(part))) {
        const added = this.texts(value).filter(isDangerousCapability);
        if (added.length > 0) audit.report('iac/dangerous-capability', line, { subject: `${added.join(', ')} on ${name}`, example: 'capabilities {\n  drop = ["ALL"]\n}' });
      }
    });
  }

  private credentials(audit: Audit, root: HclBlock): void {
    const check = (name: string, value: HclValue, line: number, example: string): void => {
      if (value.kind === 'literal' && value.quoted) audit.credential(name, value.value, line, value.start, value.end, example);
    };
    for (const entry of root.entries) check(entry.key, entry.value, entry.line, `# Remove ${entry.key} from this file. Set it when Terraform runs:\n#   export TF_VAR_${entry.key}=...`);
    for (const block of root.blocks) {
      const variable = block.type === 'variable' ? block.labels[0] : undefined;
      if (variable !== undefined) {
        const fallback = entryOf(block.entries, 'default');
        if (fallback && isCredentialName(variable)) check(variable, fallback.value, fallback.line, `variable "${variable}" {\n  type      = string\n  sensitive = true # and no default\n}`);
        continue;
      }
      visitEntries(block, ({ key, value, line }, _, siblings) => {
        // Container definitions list variables as { name = "KEY", value = "..." }.
        const listed = key === 'value' ? entryOf(siblings, 'name')?.value : undefined;
        const name = listed?.kind === 'literal' ? listed.value : key;
        const id = `${block.type === 'resource' ? `${block.labels[1] ?? ''}_` : ''}${name}`.toLowerCase().replace(/\W+/g, '_');
        check(name, value, line, `variable "${id}" {\n  type      = string\n  sensitive = true\n}\n\n${key} = var.${id} # filled from a secret store or TF_VAR_${id}`);
      });
    }
  }
}

const blockPublicAccess = (bucket: string): string =>
  `resource "aws_s3_bucket_public_access_block" "${bucket}" {\n  bucket                  = aws_s3_bucket.${bucket}.id\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}`;
