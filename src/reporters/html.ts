import { createHash } from 'node:crypto';
import { controlLabels } from '../compliance/labels.js';
import { evidenceOf } from '../compliance/posture.js';
import { ADVISORIES_DATE } from '../engine/deps/advisories.js';
import { stripControl } from '../engine/text.js';
import { type Category, type CryptoLibrary, type Finding, type LibraryStatus, type QuantumStatus, type ScanResult, SEVERITIES, type Score, type Severity } from '../engine/types.js';
import { BASICS, type Example, type Topic, topicFor, URGENCY } from '../explain/index.js';
import { logoSvg } from '../ui/theme.js';
import { VERSION } from '../version.js';
import { type AssetGroup, groupAssets, groupLibraries } from './cbom.js';
import { COMPLIANCE_STYLES, complianceSection, controlList } from './compliance-html.js';
import { LIBRARY_STATUS, libraryLabel } from './dependencies.js';
import { SCRIPT, STYLES, THEME_SCRIPT } from './html-assets.js';
import { findingPrompt } from './markdown.js';
import { coverageNotes } from './notes.js';
import { startHere, verdict } from './overview.js';
import { type Problem, problemsIn } from './problems.js';

const ESCAPES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const escapeHtml = (value: string | number): string => stripControl(String(value)).replace(/[&<>"']/g, (ch) => ESCAPES[ch] as string);

/** JSON that is safe inside a script element: no `</script>` and no HTML comments. */
const embedJson = (value: unknown): string => JSON.stringify(value).replace(/[<>&\u2028\u2029]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);

export const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;

export const SEVERITY_LABEL: Record<Severity, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' };
const CATEGORY_LABEL: Record<Category, string> = { security: 'Security hygiene', quantum: 'Quantum readiness' };

/** Each level has its own shape, so severity never depends on colour alone. */
const SHAPES: Record<string, string> = {
  CRITICAL: '<path fill="var(--critical)" d="M4 0h6l4 4v6l-4 4H4l-4-4V4z"/>',
  HIGH: '<path fill="var(--high)" d="M7 1l7 12H0z"/>',
  MEDIUM: '<path fill="var(--medium)" d="M7 0l7 7-7 7-7-7z"/>',
  LOW: '<circle cx="7" cy="7" r="5" fill="none" stroke="var(--low)" stroke-width="2.5"/>',
  vulnerable: '<path fill="var(--critical)" d="M4 0h6l4 4v6l-4 4H4l-4-4V4z"/>',
  weak: '<path fill="var(--medium)" d="M7 0l7 7-7 7-7-7z"/>',
  'quantum-safe': '<path fill="none" stroke="var(--good)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" d="M2 7.5l3.5 3.5L12 3"/>',
  none: '<path fill="none" stroke="var(--ink-2)" stroke-width="2.4" stroke-linecap="round" d="M2 7h10"/>',
};
export const tag = (shape: string, label: string): string => `<span class="tag"><svg viewBox="0 0 14 14" aria-hidden="true">${SHAPES[shape]}</svg>${escapeHtml(label)}</span>`;

const scoreColor = (score: number): string => (score >= 80 ? 'var(--good)' : score >= 60 ? 'var(--medium)' : 'var(--critical)');

const GRADE_BANDS = [['F', 60], ['D', 10], ['C', 10], ['B', 10], ['A', 10]] as const;

/** The grade on a ruler from 0 to 100, with the letters where their ranges are. */
function gradeRow(label: string, about: string, { score, grade }: Score): string {
  return `<div class="grade" style="--tone:${scoreColor(score)}">
  <h3>${escapeHtml(label)}</h3>
  <p class="muted">${escapeHtml(about)}</p>
  <strong class="letter" aria-hidden="true">${escapeHtml(grade)}</strong>
  <div class="ruler" role="img" aria-label="${escapeHtml(`${label}: grade ${grade}, ${score} out of 100`)}">
    <div class="track"><i style="width:${score}%"></i></div>
    <b class="mark" style="left:${score}%"></b>
    <div class="bands">${GRADE_BANDS.map(([letter, size]) => `<span style="flex:${size}"${grade.startsWith(letter) ? ' class="on"' : ''}>${letter}</span>`).join('')}</div>
  </div>
  <span class="points">${score} of 100</span>
</div>`;
}

/** Places the scan date on the NIST IR 8547 transition schedule. */
function deadline(result: ScanResult, groups: readonly AssetGroup[]): string {
  const vulnerable = groups.filter((group) => group.status === 'vulnerable' && !group.usages.includes('protocol')).length;
  const scanned = new Date(result.scannedAt);
  const today = scanned.getUTCFullYear() + scanned.getUTCMonth() / 12;
  const start = Math.min(2026, scanned.getUTCFullYear());
  const end = Math.max(2039, scanned.getUTCFullYear() + 2);
  const phases = [
    { from: start, to: 2031, name: 'allowed', label: 'Allowed', detail: 'until the end of 2030' },
    { from: 2031, to: 2036, name: 'deprecated', label: 'Deprecated', detail: '2031 to 2035' },
    { from: 2036, to: end, name: 'disallowed', label: 'Disallowed', detail: 'from 2036' },
  ];
  const headline =
    vulnerable > 0 ? `${plural(vulnerable, 'algorithm')} here ${vulnerable === 1 ? 'has' : 'have'} an end date` : 'No quantum-vulnerable algorithms found';
  const body =
    vulnerable > 0
      ? 'NIST retires RSA, elliptic curves and Diffie-Hellman on this schedule, at every key size. Replace key exchange first, because traffic recorded today can be opened later.'
      : 'NIST retires RSA, elliptic curves and Diffie-Hellman on this schedule. None was found in the files that were analysed.';
  return `<div class="deadline">
  <h3>${headline}</h3>
  <p class="muted">${body}</p>
  <div class="ruler" role="img" aria-label="Schedule: allowed until the end of 2030, deprecated from 2031 to 2035, disallowed from 2036">
    <b class="mark" style="left:${(((today - start) / (end - start)) * 100).toFixed(1)}%"><span>Scan date</span></b>
    <div class="phases">${phases.map((phase) => `<div class="${phase.name}" style="flex:${phase.to - phase.from}"><i></i><strong>${phase.label}</strong><span class="muted">${phase.detail}</span></div>`).join('')}</div>
  </div>
</div>`;
}

function startSection(problems: readonly Problem[]): string {
  const subjects = startHere(problems);
  if (subjects.length === 0) return '';
  const items = subjects.map(
    ({ topic: { id, title, what, urgency }, severity, places }) => `<li>
  <div>
    <h3>${escapeHtml(title)}</h3>
    <p>${escapeHtml(what)}</p>
    <p class="muted">${tag(severity, URGENCY[urgency])}<code>${escapeHtml(places[0] ?? '')}</code>${places.length > 1 ? ` and ${plural(places.length - 1, 'other place')}` : ''}</p>
  </div>
  <button type="button" class="button" data-show="${id}">Show how to fix it</button>
</li>`,
  );
  return `<section aria-labelledby="start-title"><h2 id="start-title">Start here</h2><ol class="start">${items.join('')}</ol></section>`;
}

function codeBlock(finding: Finding): string {
  const { snippet } = finding;
  const lines = snippet.lines.map((text, index) => {
    const number = snippet.startLine + index;
    return `<span${number === snippet.highlight ? ' class="hit"' : ''}><i>${number}</i>${escapeHtml(text) || ' '}</span>`;
  });
  return `<pre class="code" tabindex="0" aria-label="Code around line ${finding.line}">${lines.join('')}</pre>`;
}

function patchBlock(finding: Finding): string {
  if (!finding.aiPatch) return '';
  const { explanation, diff, model } = finding.aiPatch;
  const lines = diff.split('\n').map((text) => {
    const kind = /^\+(?!\+\+)/.test(text) ? 'add' : /^-(?!--)/.test(text) ? 'del' : '';
    return `<span${kind ? ` class="${kind}"` : ''}>${escapeHtml(text) || ' '}</span>`;
  });
  return `<h3>Suggested patch from ${escapeHtml(model)}</h3><p>${escapeHtml(explanation)} Review it before you apply it.</p><pre class="code" tabindex="0" aria-label="Suggested patch">${lines.join('')}</pre>`;
}

function findingRow(finding: Finding, index: number, controls: readonly string[]): string {
  const text = [...controls, topicFor(finding.ruleId)?.id, finding.title, finding.subject, finding.file, finding.ruleId, finding.severity, finding.cwe].filter(Boolean).join(' ').toLowerCase();
  return `<tbody data-severity="${finding.severity}" data-category="${finding.category}" data-text="${escapeHtml(text)}">
<tr>
  <td>${tag(finding.severity, SEVERITY_LABEL[finding.severity])}</td>
  <td><button type="button" class="toggle" aria-expanded="false" aria-controls="detail-${index}">${escapeHtml(finding.title)}</button>${finding.subject ? `<span class="subject">${escapeHtml(finding.subject)}</span>` : ''}</td>
  <td class="where"><code>${escapeHtml(finding.file)}:${finding.line}</code></td>
  <td class="area">${CATEGORY_LABEL[finding.category]}</td>
</tr>
<tr class="detail" id="detail-${index}" hidden>
  <td colspan="4"><div class="split">
  <div>
    ${codeBlock(finding)}
    <h3>Why it matters</h3><p>${escapeHtml(finding.why)}</p>
    <h3>How to fix it</h3><ol>${finding.fix.map((step) => `<li>${escapeHtml(step)}</li>`).join('')}</ol>
    ${finding.replacement ? `<h3>Move to</h3><p>${escapeHtml(finding.replacement)}</p>` : ''}
    ${controlList(controls)}
    ${patchBlock(finding)}
    <p class="actions"><button type="button" class="button" data-copy="${index}">Copy fix prompt</button><span class="muted">for Claude, Cursor or another AI agent</span></p>
  </div>
  <aside class="about" data-topic="${topicFor(finding.ruleId)?.id ?? ''}" aria-label="In plain words"></aside>
  </div></td>
</tr>
</tbody>`;
}

const STATUS_LABEL: Record<QuantumStatus, string> = { vulnerable: 'Quantum-vulnerable', weak: 'Weak today', 'quantum-safe': 'Quantum-safe' };
const VISIBLE_LOCATIONS = 3;

function assetRow(group: AssetGroup): string {
  const places = group.locations.map(({ file, line }) => `<li><code>${escapeHtml(file)}:${line}</code></li>`);
  const rest = places.slice(VISIBLE_LOCATIONS);
  const more = rest.length > 0 ? `<details><summary>${rest.length} more</summary><ul class="places">${rest.join('')}</ul></details>` : '';
  return `<tr>
  <td><strong>${escapeHtml(group.name)}</strong><br><span class="muted">${escapeHtml(group.family)}</span></td>
  <td>${tag(group.status, STATUS_LABEL[group.status])}</td>
  <td class="muted">${escapeHtml(group.usages.join(', ').replace(/-/g, ' '))}</td>
  <td>${escapeHtml(group.replacement ?? group.note ?? 'Keep')}</td>
  <td><ul class="places">${places.slice(0, VISIBLE_LOCATIONS).join('')}</ul>${more}</td>
</tr>`;
}

const exampleBlock = (label: string, { file, code }: Example): string => `<p class="example"><strong>${label}</strong> <span class="muted">${escapeHtml(file)}</span></p><pre class="code" tabindex="0" aria-label="${label}"><span>${code.split('\n').map((line) => escapeHtml(line) || ' ').join('</span><span>')}</span></pre>`;

/** Written once per topic. The script copies it next to each finding that opens. */
const aboutTemplate = (topic: Topic): string => `<template id="about-${topic.id}">
<h3>In plain words</h3><p>${escapeHtml(topic.what)}</p><p>${escapeHtml(topic.like)}</p>
<h3>What can happen</h3><p>${escapeHtml(topic.harm)}</p>
<h3>${URGENCY[topic.urgency]}</h3><p>${escapeHtml(topic.timing)}</p>
${topic.fine ? `<h3>When you can leave it</h3><p>${escapeHtml(topic.fine)}</p>` : ''}
<details><summary>See an example</summary>${exampleBlock('Before', topic.bad)}${exampleBlock('After', topic.good)}</details>
</template>`;

function findingsSection(findings: readonly Finding[], controls: (finding: Finding) => string[]): string {
  if (findings.length === 0) {
    return '<section aria-labelledby="findings"><h2 id="findings">Findings</h2><p class="muted lead">There are none. To keep it that way, run <code>qrypsol guard install</code>. It checks every commit for keys and old cryptography before it is saved.</p></section>';
  }
  const count = (severity: Severity): number => findings.filter((finding) => finding.severity === severity).length;
  const chips = SEVERITIES.map((severity) => `<button type="button" data-filter="${severity}" aria-pressed="false">${tag(severity, SEVERITY_LABEL[severity])}<b>${count(severity)}</b></button>`).join('');
  const topics = new Map(findings.flatMap(({ ruleId }) => topicFor(ruleId) ?? []).map((topic) => [topic.id, topic]));
  return `<section aria-labelledby="findings">
<h2 id="findings">Findings</h2>
<p class="muted lead">Open a finding to see the code, the reason and the fix.</p>
<div class="filters">
  <div class="chips" role="group" aria-label="Filter by severity"><button type="button" data-filter="" aria-pressed="true">All<b>${findings.length}</b></button>${chips}</div>
  <select id="category" aria-label="Filter by area"><option value="">All areas</option><option value="security">Security hygiene</option><option value="quantum">Quantum readiness</option></select>
  <input id="search" type="search" placeholder="Search by file, rule or algorithm" aria-label="Search findings" autocomplete="off">
  <output id="shown" aria-live="polite">${plural(findings.length, 'finding')}</output>
</div>
<div class="panel"><table id="list">
<thead><tr><th scope="col">Severity</th><th scope="col">Finding</th><th scope="col">Location</th><th scope="col">Area</th></tr></thead>
${findings.map((finding, index) => findingRow(finding, index, controls(finding))).join('\n')}
</table>
<p class="empty" id="empty" hidden>No findings match these filters. <button type="button" class="button" id="clear">Clear filters</button></p></div>
${[...topics.values()].map(aboutTemplate).join('\n')}
</section>`;
}

const GUIDE = ['where-to-start', 'severity', 'grades', 'deadlines', 'new-algorithms', 'cbom', 'false-alarm'];

/** Answers the questions that a first report raises. */
function guideSection(): string {
  const entries = GUIDE.flatMap((id) => BASICS.filter((basic) => basic.id === id));
  return `<section aria-labelledby="guide"><h2 id="guide">How to read this report</h2><p class="muted lead">Short answers for your first report. The command qrypsol explain has more.</p><div class="panel guide">${entries
    .map(({ title, text }) => `<details><summary>${escapeHtml(title)}</summary>${text.map((part) => `<p>${escapeHtml(part)}</p>`).join('')}</details>`)
    .join('')}</div></section>`;
}

function cbomSection(groups: readonly AssetGroup[]): string {
  const total = (status: QuantumStatus): number => groups.filter((group) => group.status === status).length;
  const summary =
    groups.length === 0
      ? 'No cryptographic algorithms were found in the files that were analysed.'
      : `${plural(groups.length, 'algorithm or protocol', 'algorithms and protocols')}: ${total('vulnerable')} quantum-vulnerable, ${total('weak')} weak today, ${total('quantum-safe')} quantum-safe. The full list is in qrypsol-cbom.json.`;
  const table =
    groups.length === 0
      ? ''
      : `<div class="panel"><table id="cbom-list">
<thead><tr><th scope="col">Algorithm</th><th scope="col">Status</th><th scope="col">Used for</th><th scope="col">Move to</th><th scope="col">Locations</th></tr></thead>
<tbody>${groups.map(assetRow).join('\n')}</tbody>
</table></div>`;
  return `<section aria-labelledby="cbom"><h2 id="cbom">Cryptographic bill of materials</h2><p class="muted lead">${summary}</p>${table}</section>`;
}

const LIBRARY_SHAPE: Record<LibraryStatus, string> = { unmaintained: 'HIGH', broken: 'HIGH', classical: 'vulnerable', review: 'LOW', 'post-quantum': 'quantum-safe' };

function dependencySection(libraries: readonly CryptoLibrary[]): string {
  if (libraries.length === 0) return '';
  const order: LibraryStatus[] = ['unmaintained', 'broken', 'classical', 'review', 'post-quantum'];
  const groups = groupLibraries(libraries).sort((a, b) => order.indexOf(a.library.status) - order.indexOf(b.library.status));
  const replace = groups.filter(({ library }) => library.status !== 'review' && library.status !== 'post-quantum').length;
  const rows = groups.map(({ library, locations }) => {
    const advisories = library.advisories.length > 0 ? `<br><span class="muted">${plural(library.advisories.length, 'known vulnerability', 'known vulnerabilities')}</span>` : '';
    const places = locations.map(({ file, line }) => `<li><code>${escapeHtml(file)}:${line}</code></li>`);
    const more = places.length > VISIBLE_LOCATIONS ? `<details><summary>${places.length - VISIBLE_LOCATIONS} more</summary><ul class="places">${places.slice(VISIBLE_LOCATIONS).join('')}</ul></details>` : '';
    return `<tr>
  <td><strong>${escapeHtml(libraryLabel(library))}</strong><br><span class="muted">${escapeHtml(library.ecosystem)}</span></td>
  <td>${tag(LIBRARY_SHAPE[library.status], LIBRARY_STATUS[library.status])}${advisories}</td>
  <td class="muted">${escapeHtml(library.algorithms.join(', ') || 'Several')}</td>
  <td>${escapeHtml(library.use ?? 'Keep')}</td>
  <td><ul class="places">${places.slice(0, VISIBLE_LOCATIONS).join('')}</ul>${more}</td>
</tr>`;
  });
  return `<section aria-labelledby="deps"><h2 id="deps">Crypto dependencies</h2><p class="muted lead">${plural(groups.length, 'cryptographic package')} in the dependency manifests, ${replace} to replace. Advisory data from ${ADVISORIES_DATE}.</p><div class="panel"><table id="deps-list">
<thead><tr><th scope="col">Package</th><th scope="col">Status</th><th scope="col">Provides</th><th scope="col">Move to</th><th scope="col">Declared in</th></tr></thead>
<tbody>${rows.join('\n')}</tbody>
</table></div></section>`;
}

const THEMES = [
  ['system', 'Same as system', '<path d="M2.5 3h11v7.5h-11zM6 13.5h4M8 10.5v3"/>'],
  ['light', 'Light', '<circle cx="8" cy="8" r="2.8"/><path d="M8 1v1.6M8 13.4V15M1 8h1.6M13.4 8H15M3.1 3.1l1.1 1.1M11.8 11.8l1.1 1.1M3.1 12.9l1.1-1.1M11.8 4.2l1.1-1.1"/>'],
  ['dark', 'Dark', '<path d="M13.2 9.6A5.6 5.6 0 0 1 6.4 2.8a5.6 5.6 0 1 0 6.8 6.8z"/>'],
] as const;
/** Three buttons: like the system, light or dark. Works together with THEME_SWITCH_SCRIPT. */
export const themeSwitch = `<div class="themes" role="group" aria-label="Colours">${THEMES.map(([name, label, icon]) => `<button type="button" data-choose="${name}" aria-pressed="${name === 'system'}" title="${label}"><svg viewBox="0 0 16 16" aria-hidden="true">${icon}</svg><span class="sr">${label}</span></button>`).join('')}</div>`;

export interface PageParts {
  /** For the browser tab. Plain text. */
  title: string;
  heading: string;
  /** Sentences under the heading. Plain text. */
  intro: readonly string[];
  /** HTML of the main button. */
  action?: string;
  /** Sections to jump to. */
  links?: readonly (readonly [id: string, label: string])[];
  /** HTML between header and footer. */
  body: string;
  /** HTML after the footer, such as data for the script. */
  data?: string;
  styles?: string;
}

/** One self-contained page: no external files, no network access, and no script except the two hashed below. */
export function htmlPage({ title, heading, intro, action = '', links = [], body, data = '', styles = '' }: PageParts): string {
  const hashes = [THEME_SCRIPT, SCRIPT].map((script) => `'sha256-${createHash('sha256').update(script).digest('base64')}'`).join(' ');
  const policy = `default-src 'none'; style-src 'unsafe-inline'; script-src ${hashes}; base-uri 'none'; form-action 'none'`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${policy}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(title)}</title>
<style>${STYLES}${styles}</style>
<script>${THEME_SCRIPT}</script>
</head>
<body>
<header class="top">
  <div class="brand">${logoSvg(28)}<span>QrypSol</span>${themeSwitch}</div>
  <div class="intro"><div><h1>${escapeHtml(heading)}</h1>${intro.map((text) => `<p>${escapeHtml(text)}</p>`).join('')}</div>${action}</div>
</header>
${links.length > 0 ? `<nav aria-label="Sections">${links.map(([id, label]) => `<a href="#${id}">${escapeHtml(label)}</a>`).join('')}</nav>` : ''}
<main>
${body}
</main>
<footer>Made by QrypSol ${escapeHtml(VERSION)} on this machine. This page works offline and sends nothing.</footer>
<p class="sr" id="status" role="status"></p>
${data}
<script>${SCRIPT}</script>
</body>
</html>
`;
}

export function buildHtml(result: ScanResult, plan: string): string {
  const { scores, coverage, compliance } = result;
  const groups = groupAssets(result.assets);
  const notes = coverageNotes(result);
  // A rated framework also covers servers and containers, so their findings are the evidence for it.
  const problems = problemsIn(compliance ? evidenceOf(result) : result.findings);
  const findings = problems.flatMap((problem) => problem.findings);
  const hasFindings = findings.length > 0;
  const now = new Date(result.scannedAt);
  const date = `${result.scannedAt.slice(0, 10)} at ${result.scannedAt.slice(11, 16)} UTC`;

  return htmlPage({
    title: `QrypSol report: ${result.target}`,
    heading: result.target,
    intro: [verdict(findings), `${plural(coverage.filesScanned, 'file')} scanned on ${date}. Detected secrets are redacted.`],
    ...(hasFindings ? { action: '<button type="button" class="button primary" data-copy="plan">Copy fix plan</button>' } : {}),
    links: [
      ...(compliance ? [['compliance', 'Compliance'] as const] : []),
      ['findings', `Findings (${findings.length})`],
      ['cbom', `Cryptography (${groups.length})`],
      ...(result.libraries.length > 0 ? [['deps', `Packages (${groupLibraries(result.libraries).length})`] as const] : []),
      ['guide', 'How to read this report'],
    ],
    body: `<div class="overview panel">
<div class="grades">${gradeRow('Security hygiene', 'What an attacker can use today', scores.security)}${gradeRow('Quantum readiness', 'How well your cryptography will age', scores.quantum)}</div>
${deadline(result, groups)}
</div>
${notes.length > 0 ? `<div class="notes">${notes.map((note) => `<p>${escapeHtml(note)}</p>`).join('')}</div>` : ''}
${startSection(problems)}
${compliance ? complianceSection(compliance) : ''}
${findingsSection(findings, (finding) => (compliance ? controlLabels(finding, compliance, now) : []))}
${cbomSection(groups)}
${dependencySection(result.libraries)}
${guideSection()}`,
    ...(compliance ? { styles: COMPLIANCE_STYLES } : {}),
    data: hasFindings ? `<script type="application/json" id="prompts">${embedJson({ plan, findings: findings.map(findingPrompt) })}</script>` : '',
  });
}
