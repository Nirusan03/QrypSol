import path from 'node:path';
import { stripVTControlCharacters } from 'node:util';
import { describe, expect, it, vi } from 'vitest';
import { runHarden } from '../src/commands/harden.js';
import { auditFiles, harden } from '../src/engine/iac/index.js';
import type { SourceFile } from '../src/engine/types.js';
import { renderChecklist } from '../src/reporters/checklist.js';
import { FIXTURE, fake } from './helpers.js';

const auditAll = (files: Record<string, string>): string[] =>
  auditFiles(Object.entries(files).map(([file, content]): SourceFile => ({ path: file, content })))
    .findings.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || (a.ruleId < b.ruleId ? -1 : 1)))
    .map((finding) => `${finding.ruleId.replace('iac/', '')}@${finding.line} ${finding.severity}`);

const audit = (file: string, content: string): string[] => auditAll({ [file]: content });
const docker = (content: string): string[] => audit('Dockerfile', content);
const tf = (content: string): string[] => audit('main.tf', content);
const pod = (spec: string): string[] =>
  audit('pod.yaml', `apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n${spec.replace(/^/gm, '  ')}`);

describe('Dockerfile', () => {
  it('reports an image that never leaves root', () => {
    expect(docker('FROM node:22\nCMD ["node", "a.js"]')).toEqual(['container-root@1 HIGH']);
    expect(docker('FROM node:22\nUSER root\n')).toEqual(['container-root@2 HIGH']);
    expect(docker('FROM node:22\nUSER 0:0\n')).toEqual(['container-root@2 HIGH']);
  });

  it('looks at the last USER of the final stage only', () => {
    expect(docker('FROM golang AS build\nUSER root\nRUN make\nFROM alpine\nUSER app\n')).toEqual([]);
    expect(docker('FROM golang\nUSER app\nFROM alpine\nCMD ./a\n')).toEqual(['container-root@3 HIGH']);
    expect(docker('FROM debian\nUSER app\nUSER root\nRUN apt-get update\nUSER app\n')).toEqual([]);
  });

  it('inherits the user of an earlier stage', () => {
    expect(docker('FROM node AS base\nUSER node\nFROM base\nCMD ./a\n')).toEqual([]);
  });

  it('resolves variables, and stays silent when it cannot', () => {
    expect(docker('FROM node\nARG RUN_AS=root\nUSER $RUN_AS\n')).toEqual(['container-root@3 HIGH']);
    expect(docker('FROM node\nARG RUN_AS=1000\nUSER ${RUN_AS}:${RUN_AS}\n')).toEqual([]);
    expect(docker('FROM node\nARG RUN_AS\nUSER $RUN_AS\n')).toEqual([]);
  });

  it('trusts images that are built to run without root', () => {
    expect(docker('FROM gcr.io/distroless/nodejs22-debian12:nonroot\n')).toEqual([]);
    expect(docker('FROM nginxinc/nginx-unprivileged:1.27\n')).toEqual([]);
  });

  it('reports credentials in ENV and ARG, in every notation', () => {
    const user = 'FROM a\nUSER app\n';
    expect(docker(`${user}ENV DB_PASSWORD=hunter2hunter2`)).toEqual(['hardcoded-secret@3 HIGH']);
    expect(docker(`${user}ENV DB_PASSWORD hunter2hunter2`)).toEqual(['hardcoded-secret@3 HIGH']);
    expect(docker(`${user}ENV A=1 \\\n  # comment\n  API_KEY="q7Rk2vXp9LmTz4Wc8NbY"`)).toEqual(['hardcoded-secret@5 CRITICAL']);
    expect(docker(`${user}ARG GITHUB_TOKEN=${fake('ghp_', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8')}`)).toEqual(['hardcoded-secret@3 CRITICAL']);
    expect(docker(`${user}ARG NPM_TOKEN`)).toEqual(['hardcoded-secret@3 MEDIUM']);
    expect(docker(`${user}ENV DATABASE_URL=postgres://app:Vb7nQ2xKd9@db/app`)).toEqual(['hardcoded-secret@3 HIGH']);
  });

  it('ignores names and values that hold no credential', () => {
    const lines = ['DB_PASSWORD_FILE=/run/secrets/db', 'TOKEN_TTL=3600', 'API_KEY=$KEY', 'API_KEY=', 'NEXT_PUBLIC_API_KEY=pk_12345678', 'PASSWORD=<your-password>', 'KEYBOARD=us', 'USE_TOKEN=true'];
    expect(docker(`FROM a\nUSER app\n${lines.map((line) => `ENV ${line}`).join('\n')}`)).toEqual([]);
  });

  it('reads past heredocs, comments and another escape character', () => {
    expect(docker('FROM a\nUSER app\nRUN <<EOF\nUSER root\nENV PASSWORD=abcdefgh\nEOF\n# USER root\n')).toEqual([]);
    expect(docker('# escape=`\nFROM a\nUSER app\nENV A=1 `\n  DB_PASSWORD=hunter2hunter2\n')).toEqual(['hardcoded-secret@5 HIGH']);
  });

  it('knows the names Dockerfiles go by', () => {
    for (const name of ['Dockerfile.prod', 'api.dockerfile', 'build/Containerfile']) expect(audit(name, 'FROM a\n')).toEqual(['container-root@1 HIGH']);
    expect(audit('README.md', 'FROM a\n')).toEqual([]);
  });
});

describe('Docker Compose', () => {
  const service = (body: string): string[] => audit('compose.yaml', `services:\n  app:\n    image: a\n${body.replace(/^/gm, '    ')}`);

  it('reports host access', () => {
    expect(service('privileged: true')).toEqual(['privileged-container@4 CRITICAL']);
    expect(service('network_mode: "host"')).toEqual(['host-network@4 HIGH']);
    expect(service('pid: host\nipc: host')).toEqual(['host-namespace@4 HIGH', 'host-namespace@5 HIGH']);
    expect(service('volumes:\n  - /var/run/docker.sock:/var/run/docker.sock:ro')).toEqual(['docker-socket@5 CRITICAL']);
    expect(service('volumes:\n  - type: bind\n    source: /run/docker.sock\n    target: /x')).toEqual(['docker-socket@6 CRITICAL']);
    expect(service('cap_add:\n  - NET_BIND_SERVICE\n  - CAP_SYS_ADMIN')).toEqual(['dangerous-capability@6 HIGH']);
    expect(service('user: "0:0"')).toEqual(['container-root@4 HIGH']);
  });

  it('reports credentials in environment and build arguments', () => {
    expect(service('environment:\n  DB_PASSWORD: hunter2')).toEqual(['hardcoded-secret@5 HIGH']);
    expect(service('environment:\n  - DB_PASSWORD=hunter2')).toEqual(['hardcoded-secret@5 HIGH']);
    expect(service('environment:\n  - DB_PASSWORD=${DB_PASSWORD:-hunter2}')).toEqual(['hardcoded-secret@5 MEDIUM']);
    expect(service('build:\n  args:\n    NPM_TOKEN: q7Rk2vXp9LmTz4Wc8NbY')).toEqual(['hardcoded-secret@6 CRITICAL']);
    expect(service('environment:\n  - DB_PASSWORD=${DB_PASSWORD:?required}\n  - API_KEY\n  - TOKEN=')).toEqual([]);
  });

  it('reports databases published on every interface', () => {
    expect(service('ports:\n  - "5432:5432"')).toEqual(['open-ingress@5 MEDIUM']);
    expect(service('ports:\n  - "0.0.0.0:6379:6379/tcp"')).toEqual(['open-ingress@5 MEDIUM']);
    expect(service('ports:\n  - target: 27017\n    published: "27017"')).toEqual(['open-ingress@5 MEDIUM']);
    expect(service('ports:\n  - "127.0.0.1:5432:5432"\n  - "8080:80"\n  - "5432"')).toEqual([]);
  });

  it('follows anchors and merge keys', () => {
    expect(audit('docker-compose.yml', 'x-base: &base\n  privileged: true\nservices:\n  a:\n    <<: *base\n    image: a\n  b:\n    <<: *base\n    image: b\n')).toEqual(['privileged-container@2 CRITICAL']);
  });

  it('does not treat other YAML files as Compose files', () => {
    expect(audit('config.yml', 'services:\n  app:\n    privileged: true\n')).toEqual([]);
    expect(audit('.github/workflows/ci.yml', 'jobs:\n  a:\n    services:\n      db:\n        image: postgres\n        env:\n          POSTGRES_PASSWORD: postgres\n')).toEqual([]);
  });
});

describe('Kubernetes', () => {
  const safe = 'securityContext:\n  runAsNonRoot: true\n';

  it('reports host access of a pod', () => {
    expect(pod(`${safe}hostNetwork: true\nhostPID: true\nhostIPC: true\ncontainers:\n  - name: a\n    image: a`)).toEqual([
      'host-network@8 HIGH',
      'host-namespace@9 HIGH',
      'host-namespace@10 HIGH',
    ]);
    expect(pod(`${safe}containers:\n  - name: a\n    image: a\nvolumes:\n  - name: s\n    hostPath:\n      path: /run/containerd/containerd.sock`)).toEqual(['docker-socket@14 CRITICAL']);
  });

  it('reports what a container is allowed to do', () => {
    expect(pod(`${safe}containers:\n  - name: a\n    image: a\n    securityContext:\n      privileged: true\n      capabilities:\n        add: [CHOWN, SYS_PTRACE]`)).toEqual([
      'privileged-container@12 CRITICAL',
      'dangerous-capability@14 HIGH',
    ]);
  });

  it('works out the user from the pod and the container', () => {
    expect(pod('containers:\n  - name: a\n    image: a')).toEqual(['container-root@7 MEDIUM']);
    expect(pod('containers:\n  - name: a\n    image: a\n    securityContext:\n      runAsUser: 0')).toEqual(['container-root@10 HIGH']);
    expect(pod('securityContext:\n  runAsUser: 0\ncontainers:\n  - name: a\n    image: a\n    securityContext:\n      runAsUser: 1000')).toEqual([]);
    expect(pod(`${safe}containers:\n  - name: a\n    image: a\ninitContainers:\n  - name: b\n    image: b\n    securityContext:\n      runAsNonRoot: false\n      runAsUser: 0`)).toEqual(['container-root@16 HIGH']);
  });

  it('finds pods in every workload, in lists and in several documents', () => {
    const template = 'spec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          hostNetwork: true\n          securityContext: {runAsNonRoot: true}\n          containers: [{name: a, image: a}]\n';
    expect(audit('a.yml', `apiVersion: v1\nkind: Namespace\n---\napiVersion: batch/v1\nkind: CronJob\n${template}`)).toEqual(['host-network@11 HIGH']);
    expect(audit('a.yml', `apiVersion: v1\nkind: List\nitems:\n  - apiVersion: batch/v1\n    kind: CronJob\n${template.replace(/^(?=.)/gm, '    ')}`)).toEqual(['host-network@11 HIGH']);
  });

  it('reports literal credentials, and accepts references', () => {
    const env = (body: string): string[] => pod(`${safe}containers:\n  - name: a\n    image: a\n    env:\n${body.replace(/^/gm, '      ')}`);
    expect(env('- name: DB_PASSWORD\n  value: hunter2')).toEqual(['hardcoded-secret@13 HIGH']);
    expect(env('- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: a\n      key: b\n- name: DB_PASSWORD_FILE\n  value: /etc/x\n- name: API_TOKEN\n  value: $(OTHER)')).toEqual([]);
    expect(audit('s.yaml', 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  user: app\n  cert: hunter2hunter2')).toEqual(['hardcoded-secret@6 HIGH']);
    expect(audit('s.yaml', 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: s\ndata:\n  LOG: debug\n  DB_PASSWORD: hunter2')).toEqual(['hardcoded-secret@7 HIGH']);
    expect(audit('s.yaml', 'apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: s\nspec:\n  encryptedData:\n    password: AgBy8hCqx')).toEqual([]);
  });

  it('reports rules that admit every address', () => {
    expect(audit('n.yaml', 'apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: n}\nspec:\n  ingress:\n    - from:\n        - ipBlock:\n            cidr: 0.0.0.0/0\n  egress:\n    - to:\n        - ipBlock:\n            cidr: 0.0.0.0/0')).toEqual(['open-ingress@8 HIGH']);
    expect(audit('n.yaml', 'apiVersion: v1\nkind: Service\nmetadata: {name: n}\nspec:\n  type: LoadBalancer\n  ports: [{port: 5432}]\n  loadBalancerSourceRanges:\n    - 0.0.0.0/0')).toEqual(['open-ingress@8 CRITICAL']);
  });

  it('reports a storage class that turns encryption off', () => {
    expect(audit('n.yaml', 'apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: n}\nprovisioner: ebs.csi.aws.com\nparameters:\n  encrypted: "false"')).toEqual(['unencrypted-storage@6 HIGH']);
  });

  it('does not guess at values a Helm template fills in', () => {
    const chart = `apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ include "x.fullname" . }}\nspec:\n  template:\n    spec:\n      {{- with .Values.podSecurityContext }}\n      securityContext:\n        {{- toYaml . | nindent 8 }}\n      {{- end }}\n      hostNetwork: {{ .Values.hostNetwork }}\n      containers:\n        - name: {{ .Chart.Name }}\n          image: "{{ .Values.image }}"\n          env:\n            - name: DB_PASSWORD\n              value: {{ .Values.password | quote }}\n`;
    expect(audit('templates/deployment.yaml', chart)).toEqual([]);
    expect(audit('templates/deployment.yaml', chart.replace('{{ .Values.hostNetwork }}', 'true'))).toEqual(['host-network@12 HIGH']);
  });
});

describe('Terraform', () => {
  const group = (rule: string): string[] => tf(`resource "aws_security_group" "g" {\n  ingress {\n${rule}\n  }\n}`);
  const open = 'cidr_blocks = ["0.0.0.0/0"]';

  it('rates open ingress by the ports it exposes', () => {
    expect(group(`from_port = 22\nto_port = 22\n${open}`)).toEqual(['open-ingress@5 CRITICAL']);
    expect(group(`from_port = 0\nto_port = 0\nprotocol = "-1"\n${open}`)).toEqual(['open-ingress@6 CRITICAL']);
    expect(group(`from_port = 8080\nto_port = 8080\n${open}`)).toEqual(['open-ingress@5 HIGH']);
    expect(group(`from_port = 443\nto_port = 443\n${open}`)).toEqual(['open-ingress@5 LOW']);
    expect(group('from_port = 22\nto_port = 22\nipv6_cidr_blocks = ["::/0"]')).toEqual(['open-ingress@5 CRITICAL']);
    expect(group('from_port = 22\nto_port = 22\ncidr_blocks = ["10.0.0.0/8"]')).toEqual([]);
  });

  it('knows every way AWS, Google Cloud and Azure open a port', () => {
    expect(tf(`resource "aws_security_group_rule" "g" {\n  type = "ingress"\n  from_port = 3306\n  to_port = 3306\n  ${open}\n}`)).toEqual(['open-ingress@5 CRITICAL']);
    expect(tf(`resource "aws_security_group_rule" "g" {\n  type = "egress"\n  from_port = 0\n  to_port = 0\n  ${open}\n}`)).toEqual([]);
    expect(tf('resource "aws_vpc_security_group_ingress_rule" "g" {\n  cidr_ipv4 = "0.0.0.0/0"\n  from_port = 3389\n  to_port = 3389\n}')).toEqual(['open-ingress@2 CRITICAL']);
    expect(tf('resource "google_compute_firewall" "g" {\n  allow {\n    protocol = "tcp"\n    ports = ["80", "443"]\n  }\n  source_ranges = ["0.0.0.0/0"]\n}')).toEqual(['open-ingress@6 LOW']);
    expect(tf('resource "google_compute_firewall" "g" {\n  allow {\n    protocol = "tcp"\n    ports = ["20-25"]\n  }\n  source_ranges = ["0.0.0.0/0"]\n}')).toEqual(['open-ingress@6 CRITICAL']);
    expect(tf('resource "azurerm_network_security_rule" "g" {\n  direction = "Inbound"\n  access = "Allow"\n  destination_port_range = "*"\n  source_address_prefix = "*"\n}')).toEqual(['open-ingress@5 CRITICAL']);
    expect(tf('resource "azurerm_network_security_rule" "g" {\n  direction = "Inbound"\n  access = "Deny"\n  destination_port_range = "*"\n  source_address_prefix = "*"\n}')).toEqual([]);
  });

  it('reads list notation, dynamic blocks and variable defaults from other files', () => {
    expect(tf(`resource "aws_security_group" "g" {\n  ingress = [{\n    from_port = 22\n    to_port = 22\n    ${open}\n  }]\n}`)).toEqual(['open-ingress@5 CRITICAL']);
    expect(tf(`resource "aws_security_group" "g" {\n  dynamic "ingress" {\n    for_each = var.ports\n    content {\n      from_port = ingress.value\n      to_port = ingress.value\n      ${open}\n    }\n  }\n}`)).toEqual(['open-ingress@7 HIGH']);
    const main = 'resource "aws_security_group" "g" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    cidr_blocks = [var.cidr]\n  }\n}';
    expect(auditAll({ 'a/main.tf': main, 'a/variables.tf': 'variable "cidr" {\n  default = "0.0.0.0/0"\n}' })).toEqual(['open-ingress@5 CRITICAL']);
    expect(auditAll({ 'a/main.tf': main, 'b/variables.tf': 'variable "cidr" {\n  default = "0.0.0.0/0"\n}' })).toEqual([]);
  });

  it('reports storage without encryption', () => {
    expect(tf('resource "aws_ebs_volume" "v" {\n  size = 1\n}')).toEqual(['unencrypted-storage@1 HIGH']);
    expect(tf('resource "aws_ebs_volume" "v" {\n  encrypted = false\n}')).toEqual(['unencrypted-storage@2 HIGH']);
    expect(tf('resource "aws_ebs_volume" "v" {\n  encrypted = true\n}')).toEqual([]);
    expect(tf('resource "aws_ebs_volume" "v" {\n  encrypted = var.encrypt\n}')).toEqual([]);
    expect(tf('resource "aws_instance" "v" {\n  root_block_device {\n    encrypted = false\n  }\n}')).toEqual(['unencrypted-storage@3 HIGH']);
    expect(tf('resource "aws_db_instance" "v" {\n  replicate_source_db = aws_db_instance.main.arn\n}')).toEqual([]);
    expect(tf('resource "aws_efs_file_system" "v" {}')).toEqual(['unencrypted-storage@1 HIGH']);
  });

  it('matches S3 buckets with their encryption settings in any file of the module', () => {
    const bucket = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}';
    const settings = (ref: string): string => `resource "aws_s3_bucket_server_side_encryption_configuration" "b" {\n  bucket = ${ref}\n}`;
    expect(tf(bucket)).toEqual(['unencrypted-storage@1 MEDIUM']);
    expect(auditAll({ 'a.tf': bucket, 'b.tf': settings('aws_s3_bucket.b.id') })).toEqual([]);
    expect(auditAll({ 'a.tf': bucket, 'b.tf': settings('aws_s3_bucket.other.id') })).toEqual(['unencrypted-storage@1 MEDIUM']);
    expect(auditAll({ 'a.tf': bucket, 'b.tf': settings('each.value') })).toEqual([]);
    expect(tf('resource "aws_s3_bucket" "b" {\n  server_side_encryption_configuration {\n  }\n}')).toEqual([]);
  });

  it('reports public buckets and databases', () => {
    expect(tf('resource "aws_s3_bucket_acl" "b" {\n  acl = "public-read"\n}')).toEqual(['public-storage@2 HIGH']);
    expect(tf('resource "aws_s3_bucket_acl" "b" {\n  acl = "private"\n}')).toEqual([]);
    expect(tf('resource "aws_s3_bucket_public_access_block" "b" {\n  block_public_acls = true\n  block_public_policy = false\n}')).toEqual(['public-storage@3 HIGH']);
    expect(tf('resource "google_storage_bucket_iam_member" "b" {\n  member = "allUsers"\n}')).toEqual(['public-storage@2 HIGH']);
    expect(tf('resource "aws_db_instance" "b" {\n  storage_encrypted = true\n  publicly_accessible = true\n}')).toEqual(['public-database@3 HIGH']);
  });

  it('reports literal credentials wherever they sit', () => {
    expect(tf('provider "x" {\n  password = "hunter2"\n}')).toEqual(['hardcoded-secret@2 HIGH']);
    expect(tf('variable "db_password" {\n  default = "hunter2"\n}')).toEqual(['hardcoded-secret@2 HIGH']);
    expect(tf('resource "aws_lambda_function" "f" {\n  environment {\n    variables = {\n      API_KEY = "q7Rk2vXp9LmTz4Wc8NbY"\n    }\n  }\n}')).toEqual(['hardcoded-secret@4 CRITICAL']);
    expect(audit('prod.tfvars', 'region = "eu"\ndb_password = "hunter2"')).toEqual(['hardcoded-secret@2 HIGH']);
    expect(tf('resource "x" "y" {\n  password = var.p\n  secret = "${var.s}"\n  token = data.x.y\n  password_length = 20\n  secret_name = "prod/db"\n}\nvariable "p" {\n  description = "password"\n}')).toEqual([]);
  });

  it('looks into container definitions', () => {
    expect(tf('resource "aws_ecs_task_definition" "t" {\n  network_mode = "host"\n  container_definitions = jsonencode([{\n    name = "a"\n    privileged = true\n    user = "root"\n    environment = [{ name = "DB_PASSWORD", value = "hunter2" }]\n  }])\n}')).toEqual([
      'host-network@2 HIGH',
      'privileged-container@5 CRITICAL',
      'container-root@6 HIGH',
      'hardcoded-secret@7 HIGH',
    ]);
  });

  it('is not confused by comments, heredocs, templates and broken files', () => {
    expect(tf('# password = "hunter2"\n// password = "hunter2"\n/* resource "aws_ebs_volume" "v" {} */\nlocals {\n  doc = <<-EOT\n    password = "hunter2"\n  EOT\n  a = "${join(",", ["x}", "y"])}"\n}\nresource "aws_ebs_volume" "v" {}')).toEqual(['unencrypted-storage@10 HIGH']);
    expect(tf('resource "aws_ebs_volume" "v" {\n  size = \n}\n}}}\nresource "aws_ebs_volume" "w" {')).toEqual(['unencrypted-storage@1 HIGH', 'unencrypted-storage@5 HIGH']);
  });
});

describe('results', () => {
  it('never shows a credential, not even a weak one', () => {
    const secrets = ['hunter2', 'pa$$ word', 'zz9'];
    const { findings } = auditFiles([
      { path: 'Dockerfile', content: `FROM a\nENV DB_PASSWORD=${secrets[0]}\nENV API_TOKEN="${secrets[1]}"\n` },
      { path: 'compose.yml', content: `services:\n  a:\n    image: a\n    environment:\n      A_PASSWORD: ${secrets[2]}\n      B_PASSWORD: '${secrets[1]}'\n` },
      { path: 'main.tf', content: `provider "x" {\n  password = "${secrets[0]}"\n  token = "${secrets[2]}"\n}` },
      { path: 's.yaml', content: `apiVersion: v1\nkind: Secret\ndata:\n  x: ${secrets[0]}\n  y: |\n    ${secrets[1]}\n    ${secrets[2]}\n` },
    ]);
    expect(findings).toHaveLength(8);
    const text = JSON.stringify(findings);
    for (const secret of secrets) expect(text).not.toContain(secret);
  });

  it('gives each finding a fix that uses the names in the file', () => {
    const { findings } = auditFiles([
      { path: 'Dockerfile', content: 'FROM node:22\n' },
      { path: 'main.tf', content: 'resource "aws_s3_bucket" "exports" {}\n' },
      { path: 'compose.yml', content: 'services:\n  db:\n    image: postgres\n    ports: ["5432:5432"]\n' },
    ]);
    expect(Object.fromEntries(findings.map((finding) => [finding.file, finding.example]))).toMatchObject({
      Dockerfile: expect.stringContaining('USER node'),
      'main.tf': expect.stringContaining('aws_s3_bucket.exports.id'),
      'compose.yml': expect.stringContaining('127.0.0.1:5432:5432'),
    });
    for (const finding of findings) expect(finding.example).toBeTruthy();
  });

  it('honours inline suppressions and disabled rules', () => {
    expect(docker('# qrypsol-ignore iac/container-root needs root for iptables\nFROM a\n')).toEqual([]);
    expect(auditFiles([{ path: 'Dockerfile', content: 'FROM a\n' }], new Set(['iac/container-root'])).findings).toEqual([]);
  });

  it('finds every planted problem in the fixture and none of the decoys', async () => {
    const result = await harden(FIXTURE);
    const found = result.findings.map(({ file, line, ruleId, severity, subject }) => `${file}:${line} ${ruleId} ${severity}${subject ? ` (${subject})` : ''}`).sort();
    expect(found).toMatchSnapshot();
    expect(result.formats).toEqual({ Dockerfile: 1, 'Docker Compose': 1, Kubernetes: 1, Terraform: 2 });
    expect(found.filter((line) => /cache|migrate|reporting|logs/.test(line))).toEqual([]);
  });

  it('accepts a single file', async () => {
    const result = await harden(path.join(FIXTURE, 'infra/storage.tf'));
    expect(result.findings.map((finding) => finding.file)).toEqual(['storage.tf', 'storage.tf', 'storage.tf']);
  });
});

describe('checklist', () => {
  const render = (files: Record<string, string>): string => {
    const report = auditFiles(Object.entries(files).map(([file, content]) => ({ path: file, content })));
    return stripVTControlCharacters(renderChecklist({ ...report, target: 'app', durationMs: 5, skippedLarge: 0, excluded: 0, disabledRules: [] }));
  };

  it('lists failed checks with place, reason and fix, worst first', () => {
    const text = render({ Dockerfile: 'FROM node:22\n', 'compose.yml': 'services:\n  a:\n    image: a\n    privileged: true\n' });
    expect(text).toMatch(/■ Critical +Privileged container +iac\/privileged-container[\s\S]*compose\.yml:4 +a\n[\s\S]*▲ High +Container runs as root[\s\S]*Dockerfile:1 +no USER instruction/);
    expect(text).toContain('controls the machine');
    expect(text).toContain('USER node');
  });

  it('ticks off only the checks that ran', () => {
    const text = render({ Dockerfile: 'FROM a\nUSER app\n' });
    expect(text).toContain('✓ Containers do not run as root');
    expect(text).toContain('✓ No credentials in deployment config');
    expect(text).not.toMatch(/✓.*(?:privileged|bucket)/i);
    expect(text).toMatch(/2 of 2 checks passed/);
  });

  it('says so when there is nothing to check', () => {
    expect(render({ 'a.txt': 'x' })).toMatch(/No Dockerfiles, Compose files, Kubernetes manifests or Terraform files/);
  });

  it('shortens long lists instead of flooding the terminal', () => {
    const services = Array.from({ length: 60 }, (_, i) => `  s${i}:\n    image: a\n    privileged: true\n`).join('');
    const text = render({ 'compose.yml': `services:\n${services}` });
    expect(text).toContain('and 50 more');
    expect(text.split('\n').length).toBeLessThan(100);
  });

  it('fails the command at the threshold, and never without one', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      expect(await runHarden(FIXTURE, {})).toBe(false);
      expect(await runHarden(FIXTURE, { failOn: 'CRITICAL' })).toBe(true);
      expect(await runHarden(path.join(FIXTURE, 'infra/storage.tf'), { failOn: 'CRITICAL' })).toBe(false);
      const output = log.mock.calls.flat().join('\n');
      for (const secret of ['q7Rk2vXp9LmTz4Wc8NbY', 'Vb7nQ2xKd9', 'Zk4Tn8Wq2Lx7Vb3Rm9Pd', 'aHVudGVyMi1mb3ItdGVzdHM', 'Hq8Zt3Nw6Kc1Xv5J']) expect(output).not.toContain(secret);
    } finally {
      log.mockRestore();
    }
  });
});
