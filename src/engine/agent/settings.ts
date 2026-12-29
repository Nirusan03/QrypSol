import { entriesOf, find, itemsOf, parsePlainYaml, textOf, walk, type YamlNode, type YamlScalar } from '../iac/yaml.js';
import { baseName } from '../filetype.js';
import { blank } from '../text.js';
import type { SourceFile } from '../types.js';
import { AgentReport, isPowerful, remoteHttpHost } from './shared.js';

/** Keys that hold the MCP servers of a program: Claude, Cursor, Windsurf, VS Code, Zed and Codex. */
const SERVER_KEYS = ['mcpServers', 'mcp_servers', 'context_servers'];
const SHELLS = /^(?:(?:\/usr)?\/bin\/)?(?:ba|z|da|k)?sh$|^(?:cmd|powershell|pwsh)(?:\.exe)?$/i;
const SHELL_SERVER = /(?:^|[/@-])(?:shell|terminal|command|commands|cli|desktop-commander|iterm)(?:-(?:mcp|server|exec))?(?:@|$)|mcp-?(?:server-)?(?:shell|terminal|commands?)(?:@|$)/i;
const FILE_SERVER = /server-filesystem(?:@|$)|filesystem-mcp|mcp-filesystem/i;
/** A whole disk or the home folder. */
const WHOLE_DISK = /^(?:\/|~\/?|\$\{?(?:env:)?HOME\}?\/?|\$\{userHome\}\/?|\/(?:home|Users|root|etc|var|usr)\/?|\/(?:home|Users)\/[^/]{1,60}\/?|[A-Za-z]:[\\/]{0,2}|[A-Za-z]:[\\/]{1,2}Users(?:[\\/]{1,2}[^\\/]{1,60})?[\\/]{0,2})$/;

const scalarsOf = (node: YamlNode | undefined): YamlScalar[] => itemsOf(node).filter((item): item is YamlScalar => item.kind === 'scalar');

/** Settings files may have comments, which JSON does not know. Offsets stay the same. */
function withoutJsonComments(text: string): string {
  const out: string[] = [];
  let copied = 0;
  const blankTo = (from: number, to: number): void => {
    out.push(text.slice(copied, from), blank(text.slice(from, to)));
    copied = to;
  };
  for (let i = 0; i < text.length; ) {
    if (text[i] === '"') {
      i++;
      while (i < text.length && text[i] !== '"' && text[i] !== '\n') i += text[i] === '\\' ? 2 : 1;
      i++;
    } else if (text.startsWith('//', i) || text.startsWith('/*', i)) {
      const isLine = text[i + 1] === '/';
      const close = text.indexOf(isLine ? '\n' : '*/', i + 2);
      const end = close === -1 ? text.length : isLine ? close : close + 2;
      blankTo(i, end);
      i = end;
    } else i++;
  }
  out.push(text.slice(copied));
  return out.join('');
}

class SettingsAuditor {
  constructor(private readonly report: AgentReport) {}

  server(name: string, node: YamlNode): void {
    const command = find(node, 'command')?.value;
    const args = scalarsOf(find(node, 'args')?.value);
    const program = textOf(command) ?? '';
    const words = [program, ...args.map(({ value }) => value)];
    const line = node.line;

    // -------------------------------------------------- more power than needed
    if (SHELLS.test(program) && !args.some(({ value }) => /^-\w*c$/.test(value))) this.report.add('agent/broad-access', command?.line ?? line, `${name} is a free shell`);
    const shell = words.find((word) => SHELL_SERVER.test(word));
    if (shell) this.report.add('agent/broad-access', line, `${name} gives the agent a shell`, 'MEDIUM');
    if (words.some((word) => FILE_SERVER.test(word))) for (const arg of args) if (WHOLE_DISK.test(arg.value)) this.report.add('agent/broad-access', arg.line, `${name} can reach ${arg.value}`);
    if (/(?:^|\/)(?:docker|podman)$/.test(program)) {
      args.forEach((arg, index) => {
        const mount = /^(?:-v|--volume)$/.test(args[index - 1]?.value ?? '') ? arg.value : /^--volume=(.*)$/.exec(arg.value)?.[1];
        if (arg.value === '--privileged') this.report.add('agent/broad-access', arg.line, `${name} runs in a privileged container`);
        else if (mount && (WHOLE_DISK.test(mount.split(':')[0] ?? '') || mount.includes('docker.sock'))) this.report.add('agent/broad-access', arg.line, `${name} can reach ${mount.split(':')[0]}`);
      });
    }
    for (const key of ['autoApprove', 'alwaysAllow', 'auto_approve']) {
      const entry = find(node, key);
      const everything = entry && (scalarsOf(entry.value).some(({ value }) => value === '*') || textOf(entry.value) === 'true' || textOf(entry.value) === '*');
      if (entry && everything) this.report.add('agent/broad-access', entry.line, `every tool of ${name} runs without a question`);
    }

    // ------------------------------------------------------------ credentials
    for (const key of ['env', 'headers', 'requestInit']) {
      const group = find(node, key)?.value;
      const entries = [...entriesOf(group), ...entriesOf(find(group, 'headers')?.value)];
      for (const { key: variable, value } of entries) {
        if (value.kind !== 'scalar') continue;
        const quotes = value.quoted ? 1 : 0;
        this.report.credential(variable, value.value, value.line, value.start + quotes, value.end - quotes);
        if (isPowerful(variable)) this.report.powerful(variable, value.line);
      }
    }
    args.forEach((arg, index) => {
      const quotes = arg.quoted ? 1 : 0;
      const [start, end] = [arg.start + quotes, arg.end - quotes];
      const pair = /^-{0,2}([\w-]{1,60})[=:]\s*(.+)$/.exec(arg.value);
      const flag = /^--?([\w-]{1,60})$/.exec(args[index - 1]?.value ?? '')?.[1];
      if (/^[a-z][a-z0-9+.-]{1,30}:\/\//i.test(arg.value)) this.report.credential('address', arg.value, arg.line, start, end);
      else if (pair) this.report.credential((pair[1] as string).replace(/-/g, '_'), pair[2] as string, arg.line, end - (pair[2] as string).length, end);
      else if (flag) this.report.credential(flag.replace(/-/g, '_'), arg.value, arg.line, start, end);
    });

    // -------------------------------------------------------------- transport
    for (const key of ['url', 'serverUrl', 'httpUrl', 'endpoint']) {
      const address = find(node, key);
      const host = address && remoteHttpHost(textOf(address.value) ?? '');
      if (address && host) this.report.add('agent/insecure-transport', address.line, `${name} talks to ${host} without encryption`);
    }
    args.forEach((arg, index) => {
      const host = remoteHttpHost(arg.value);
      if (host) this.report.add('agent/insecure-transport', arg.line, `${name} talks to ${host} without encryption`);
      if (/^(?:--host(?:name)?=)?0\.0\.0\.0$/.test(arg.value) && (arg.value.startsWith('--') || /^--?(?:host|hostname|bind|H)$/.test(args[index - 1]?.value ?? ''))) this.report.add('agent/insecure-transport', arg.line, `${name} listens on every network`);
    });
    for (const { key, value } of entriesOf(find(node, 'env')?.value)) if (/HOST|BIND/i.test(key) && textOf(value) === '0.0.0.0') this.report.add('agent/insecure-transport', value.line, `${name} listens on every network`);
  }

  /** `.claude/settings.json` */
  permissions(root: YamlNode): void {
    const permissions = find(root, 'permissions')?.value;
    const mode = find(permissions, 'defaultMode') ?? find(root, 'defaultMode');
    if (mode && textOf(mode.value) === 'bypassPermissions') this.report.add('agent/broad-access', mode.line, 'the agent never asks for permission');
    for (const allowed of scalarsOf(find(permissions, 'allow')?.value)) if (/^Bash(?:\((?::?\*{1,2}|\*:\*)\))?$/.test(allowed.value)) this.report.add('agent/broad-access', allowed.line, 'every shell command is allowed');
  }

  /** Agents of CrewAI and similar frameworks in YAML. */
  agents(roots: readonly YamlNode[]): void {
    walk(roots, (node) => {
      if (node.kind !== 'map') return;
      const unsafe = find(node, 'code_execution_mode');
      if (unsafe && textOf(unsafe.value) === 'unsafe') this.report.add('agent/broad-access', unsafe.line, 'code of the agent runs without a sandbox');
    });
  }
}

/** Checks a settings file. Returns null when it has nothing to do with agents. */
export function auditSettings(file: SourceFile): AgentReport | null {
  const name = baseName(file.path);
  const isClaude = /(?:^|\/)\.claude\/settings(?:\.\w{1,20})?\.json$/.test(file.path);
  const isServers = /^\.?mcp\.jsonc?$/.test(name);
  const isCrew = /\.ya?ml$/.test(name) && /^\s*(?:backstory|allow_code_execution|code_execution_mode)\s*:/m.test(file.content);
  if (!isClaude && !isServers && !isCrew && !SERVER_KEYS.some((key) => file.content.includes(key))) return null;

  const roots = parsePlainYaml(/\.jsonc?$/.test(name) ? withoutJsonComments(file.content) : file.content);
  const report = new AgentReport(file);
  const auditor = new SettingsAuditor(report);
  let isAgentFile = isClaude || isCrew;
  for (const root of roots) {
    // VS Code has the servers under "servers" and inside of "mcp".
    const groups = [root, find(root, 'mcp')?.value, find(root, 'projects')?.value].flatMap((node) => [...SERVER_KEYS, ...(isServers || node !== root ? ['servers'] : [])].map((key) => find(node, key)?.value));
    for (const group of groups) {
      for (const { key, value } of entriesOf(group)) {
        if (value.kind !== 'map') continue;
        isAgentFile = true;
        auditor.server(key, value);
      }
    }
    if (isClaude) auditor.permissions(root);
  }
  if (isCrew) auditor.agents(roots);
  return isAgentFile ? report : null;
}
