import { scanFile, scoresFor } from '../src/engine/file.js';
import { auditFiles } from '../src/engine/iac/auditor.js';
import { compareFindings } from '../src/engine/scorer.js';
import type { Finding, ScanResult } from '../src/engine/types.js';
import { type AssetGroup, buildCbom, groupAssets } from '../src/reporters/cbom.js';
import { buildPlan } from '../src/reporters/markdown.js';

/** The rules look at the name of a file, so each type stands for one. */
export const FILE_TYPES: Readonly<Record<string, { label: string; file: string }>> = {
  js: { label: 'JavaScript or TypeScript', file: 'auth.ts' },
  python: { label: 'Python', file: 'signing.py' },
  go: { label: 'Go', file: 'main.go' },
  java: { label: 'Java', file: 'Main.java' },
  kotlin: { label: 'Kotlin', file: 'Main.kt' },
  rust: { label: 'Rust', file: 'main.rs' },
  php: { label: 'PHP', file: 'index.php' },
  ruby: { label: 'Ruby', file: 'app.rb' },
  nginx: { label: 'Nginx', file: 'nginx.conf' },
  docker: { label: 'Dockerfile', file: 'Dockerfile' },
  yaml: { label: 'Compose or Kubernetes', file: 'compose.yaml' },
  terraform: { label: 'Terraform', file: 'main.tf' },
  package: { label: 'package.json', file: 'package.json' },
  requirements: { label: 'requirements.txt', file: 'requirements.txt' },
  gomod: { label: 'go.mod', file: 'go.mod' },
  cargo: { label: 'Cargo.toml', file: 'Cargo.toml' },
  shell: { label: 'Shell script', file: 'deploy.sh' },
  env: { label: '.env file', file: '.env' },
};

export interface Report {
  findings: Finding[];
  scores: ScanResult['scores'];
  algorithms: AssetGroup[];
  cbom: string;
  /** The fix plan for all findings. Empty when there are none. */
  prompt: string;
  parseFailed: boolean;
}

/** Runs the rules of `scan` and `harden` on one text. */
export function analyze(type: string, code: string): Report {
  let path = FILE_TYPES[type]?.file ?? 'file.txt';
  if (type === 'yaml' && /^apiVersion:/m.test(code)) path = 'deployment.yaml';
  let report = scanFile({ path, content: code });
  if (report.parseFailed && type === 'js') {
    // Angle brackets can be a type cast or JSX. Only one of the two parses.
    const asJsx = scanFile({ path: 'auth.tsx', content: code });
    if (!asJsx.parseFailed) report = asJsx;
  }
  // Both commands know passwords in configuration. One finding per line is enough here.
  const secretLines = new Set(report.findings.filter(({ ruleId }) => ruleId.startsWith('secret/')).map(({ line }) => line));
  const infrastructure = auditFiles([{ path, content: code }]).findings.filter(({ ruleId, line }) => !/secret|credential/.test(ruleId) || !secretLines.has(line));
  const findings = [...report.findings, ...infrastructure].sort(compareFindings);
  const result: ScanResult = {
    target: path,
    targetKind: 'file',
    scannedAt: new Date().toISOString(),
    durationMs: 0,
    findings,
    assets: report.assets,
    libraries: report.libraries,
    scores: scoresFor(findings),
    coverage: { filesScanned: 1, skippedLarge: 0, skippedBinary: 0, secretsOnly: {}, parseFailures: report.parseFailed ? [path] : [], excluded: 0, suppressed: report.suppressed, disabledRules: [] },
  };
  return {
    findings,
    scores: result.scores,
    algorithms: groupAssets(report.assets),
    cbom: JSON.stringify(buildCbom(result), null, 2),
    prompt: findings.length > 0 ? buildPlan(result, 'claude') : '',
    parseFailed: report.parseFailed,
  };
}

/** First match wins, so the more specific patterns come first. Each one starts at a fixed word or at the start of a line. */
const CLUES: readonly (readonly [type: string, pattern: RegExp])[] = [
  ['php', /^<\?php/],
  ['shell', /^#!.{0,40}\b(?:ba|z|da)?sh\b/],
  ['python', /^#!.{0,40}\bpython/],
  ['package', /^\{[^]{0,2000}?"(?:dependencies|devDependencies)"[ \t]{0,4}:/],
  ['docker', /^FROM [\w./:@${}-]{1,200}[ \t]*(?:AS \w+)?$/im],
  ['terraform', /^(?:resource|data|provider|variable|module|terraform)(?: "[\w-]{1,80}"){0,2} \{/m],
  ['yaml', /^(?:apiVersion|services):/m],
  ['nginx', /^[ \t]{0,20}(?:server|http|upstream [\w.-]{1,80}|location [^\s{]{1,80}) ?\{$|^[ \t]{0,20}ssl_\w{1,30} /m],
  ['cargo', /^\[(?:package|dependencies|workspace)[\w.-]{0,40}\]$/m],
  ['gomod', /^module [\w./-]{1,200}$/m],
  ['go', /^package \w{1,80}$/m],
  ['java', /^(?:package [\w.]{1,200};|import (?:static )?javax?\.[\w.*]{1,200};|public (?:final |abstract )?(?:class|interface|enum|record) )/m],
  ['rust', /^(?:use [\w:]{1,120}(?:::\{|;)|(?:pub )?fn \w{1,80}\(|#\[derive)/m],
  ['js', /^(?:import (?:[\w*{]|["'])[^\n]{0,300}["'];?$|(?:export )?(?:const|let|var|async function|function) |export default |["']use strict)/m],
  ['kotlin', /^(?:import (?:java|javax|kotlin|org|com)\.[\w.*]{1,200}$|(?:private |suspend )?fun [\w.]{1,80}\()/m],
  ['ruby', /^(?:require(?:_relative)? ['"]|module [A-Z]|class [A-Z]\w{0,80}(?: < [\w:]{1,80})?$)/m],
  ['python', /^(?:import [\w.]{1,80}(?: as \w{1,80})?$|from [\w.]{1,120} import |def \w{1,80}\(|class \w{1,80}[(:])/m],
  ['requirements', /^[A-Za-z][\w.-]{0,80}(?:\[[\w,-]{1,80}\])?[ \t]?(?:==|>=|~=)[ \t]?\d/m],
  ['env', /^(?:export )?[A-Z][A-Z0-9_]{1,80}=/m],
  ['js', /\b(?:require\(['"]|=> [{(]|console\.log\()/],
];
const LOOKED_AT = 20_000;

/** Null when nothing gives the type away. */
export function guessType(code: string): string | null {
  const text = code.slice(0, LOOKED_AT).replace(/\r/g, '').trimStart();
  return CLUES.find(([, pattern]) => pattern.test(text))?.[0] ?? null;
}
