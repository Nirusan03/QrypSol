import chalk from 'chalk';
import Table from 'cli-table3';
import { stripControl } from '../engine/text.js';
import { SEVERITIES, type Score, type Severity } from '../engine/types.js';
import { VERSION } from '../version.js';
import { combine, projectName, type WorkspaceProject, type WorkspaceRun } from '../workspace/scan.js';
import { groupAssets } from './cbom.js';
import { escapeHtml, plural, SEVERITY_LABEL, tag } from './html.js';
import { STYLES } from './html-assets.js';
import { coverageNotes } from './notes.js';
import { reportList, truncate, type WrittenReport } from './terminal.js';

const paint = ({ score, grade }: Score): string => (score >= 80 ? chalk.green : score >= 60 ? chalk.yellow : chalk.red)(`${grade} (${score})`);

export function renderWorkspace(run: WorkspaceRun, reports: readonly WrittenReport[]): string {
  const files = run.projects.reduce((sum, { result }) => sum + result.coverage.filesScanned, 0);
  const table = new Table({
    head: ['#', 'Project', 'Security', 'Quantum', 'Critical', 'High', 'Medium', 'Low'].map((text) => chalk.bold(text)),
    colAligns: ['right', 'left', 'left', 'left', 'right', 'right', 'right', 'right'],
    style: { head: [], border: ['gray'] },
    chars: { mid: '', 'left-mid': '', 'mid-mid': '', 'right-mid': '' },
  });
  for (const project of run.projects) {
    const { rank, result, counts } = project;
    table.push([rank, truncate(projectName(project), 40), paint(result.scores.security), paint(result.scores.quantum), ...SEVERITIES.map((severity) => (counts[severity] === 0 ? chalk.dim('0') : String(counts[severity])))]);
  }
  const notes = workspaceNotes(run);
  return [
    `${chalk.bold('Scanned')} ${stripControl(run.target)} ${chalk.dim(`(${plural(run.projects.filter(({ kind }) => kind !== 'shared').length, 'project')}, ${plural(files, 'file')}, ${(run.durationMs / 1000).toFixed(2)}s)`)}`,
    '',
    chalk.bold('Leaderboard'),
    table.toString(),
    chalk.dim('Ranked by both scores together. Run qrypsol scan on a project for its fix plan.'),
    '',
    ...(notes.length > 0 ? [...notes.map((note) => chalk.yellow(`! ${note}`)), ''] : []),
    reportList(reports),
  ].join('\n');
}

function workspaceNotes(run: WorkspaceRun): string[] {
  const { empty } = run;
  const shown = empty.slice(0, 3).map(stripControl).join(', ');
  return [
    ...(empty.length > 0 ? [`Without a grade, because ${empty.length === 1 ? 'it has' : 'they have'} no text files: ${shown}${empty.length > 3 ? ` and ${empty.length - 3} more` : ''}.`] : []),
    ...coverageNotes(combine(run)),
  ];
}

const MAX_RULES = 8;

/** The kinds of findings in a project, the most severe first. */
function rulesOf({ result }: WorkspaceProject): { title: string; severity: Severity; count: number }[] {
  const rules = new Map<string, { title: string; severity: Severity; count: number }>();
  for (const { ruleId, severity, title } of result.findings) {
    const key = `${severity}\0${ruleId}`;
    const rule = rules.get(key) ?? { title, severity, count: 0 };
    rule.count++;
    rules.set(key, rule);
  }
  return [...rules.values()];
}

const meter = ({ score, grade }: Score): string => {
  const color = score >= 80 ? 'var(--good)' : score >= 60 ? 'var(--medium)' : 'var(--critical)';
  return `<strong>${escapeHtml(grade)}</strong> <span class="muted">${score} of 100</span><span class="meter"><i style="width:${score}%;background:${color}"></i></span>`;
};

function projectRow(project: WorkspaceProject): string {
  const { rank, result, counts } = project;
  const rules = rulesOf(project);
  const rest = rules.length - MAX_RULES;
  const vulnerable = groupAssets(result.assets).filter(({ status }) => status !== 'quantum-safe').map(({ name }) => name);
  const details =
    rules.length === 0
      ? '<span class="muted">No findings</span>'
      : `<details><summary>${plural(result.findings.length, 'finding')}</summary><ul class="kinds">${rules
          .slice(0, MAX_RULES)
          .map(({ title, severity, count }) => `<li>${tag(severity, SEVERITY_LABEL[severity])} ${escapeHtml(title)}${count > 1 ? ` <span class="muted">${count} times</span>` : ''}</li>`)
          .join('')}${rest > 0 ? `<li class="muted">${plural(rest, 'more kind')}</li>` : ''}</ul>${vulnerable.length > 0 ? `<p class="muted">Algorithms to replace: ${escapeHtml(vulnerable.slice(0, 8).join(', '))}${vulnerable.length > 8 ? ` and ${vulnerable.length - 8} more` : ''}</p>` : ''}</details>`;
  return `<tr>
  <td class="rank">${rank}</td>
  <td><strong>${escapeHtml(projectName(project))}</strong><br><span class="muted">${plural(result.coverage.filesScanned, 'file')}</span></td>
  <td>${meter(result.scores.security)}</td>
  <td>${meter(result.scores.quantum)}</td>
  <td>${SEVERITIES.map((severity) => (counts[severity] > 0 ? `<span class="count">${tag(severity, String(counts[severity]))}<span class="sr"> ${SEVERITY_LABEL[severity]}</span></span>` : '')).join('')}${details}</td>
</tr>`;
}

const WORKSPACE_STYLES = `
#board td { padding-top: 14px; padding-bottom: 14px; }
#board .rank { width: 48px; font-size: 20px; font-weight: 640; font-variant-numeric: tabular-nums; }
#board td:nth-child(2) { overflow-wrap: anywhere; }
#board td:nth-child(3), #board td:nth-child(4) { width: 170px; }
#board td:nth-child(5) { width: 34%; }
#board details summary { cursor: pointer; color: var(--brand, var(--accent)); font-size: 14px; }
#board details p { margin-top: 8px; font-size: 14px; }
.meter { display: block; height: 6px; margin-top: 8px; border-radius: 3px; background: var(--line); overflow: hidden; }
.meter i { display: block; height: 100%; }
.count { margin-right: 14px; }
.kinds { margin: 8px 0 0; padding: 0; list-style: none; }
.kinds li + li { margin-top: 4px; }
.legend { display: flex; flex-wrap: wrap; gap: 6px 18px; margin: 6px 0 14px; color: var(--ink-2); }
@media (max-width: 720px) { #board td { width: auto !important; padding: 4px 0; } }
`;

/** One page without scripts, external files or network access. */
export function buildWorkspaceHtml(run: WorkspaceRun): string {
  const notes = workspaceNotes(run);
  const count = run.projects.filter(({ kind }) => kind !== 'shared').length;
  const date = `${run.scannedAt.slice(0, 10)} at ${run.scannedAt.slice(11, 16)} UTC`;
  const totals = SEVERITIES.map((severity) => [severity, run.projects.reduce((sum, { counts }) => sum + counts[severity], 0)] as const);
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>QrypSol workspace: ${escapeHtml(run.target)}</title>
<style>${STYLES}${WORKSPACE_STYLES}</style>
</head>
<body>
<header class="top">
  <div>
    <h1>QrypSol workspace ${escapeHtml(run.target)}</h1>
    <p class="muted">${plural(count, 'project')} scanned on ${date}. Detected secrets are redacted.</p>
  </div>
</header>
<main>
  ${notes.length > 0 ? `<div class="notes">${notes.map((note) => `<p>${escapeHtml(note)}</p>`).join('')}</div>` : ''}
  <section aria-labelledby="board-title">
  <h2 id="board-title">Leaderboard</h2>
  <p class="legend">${totals.map(([severity, sum]) => tag(severity, `${sum} ${SEVERITY_LABEL[severity].toLowerCase()}`)).join('')}</p>
  <table id="board">
  <thead><tr><th scope="col">Rank</th><th scope="col">Project</th><th scope="col">Security hygiene</th><th scope="col">Quantum readiness</th><th scope="col">Findings</th></tr></thead>
  <tbody>${run.projects.map(projectRow).join('\n')}</tbody>
  </table>
  </section>
</main>
<footer>Ranked by both scores together. Made by QrypSol ${escapeHtml(VERSION)} on this machine. This page works offline and sends nothing.</footer>
</body>
</html>
`;
}
