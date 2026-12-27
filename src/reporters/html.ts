import { createHash } from 'node:crypto';
import { controlLabels } from '../compliance/labels.js';
import { evidenceOf } from '../compliance/posture.js';
import { ADVISORIES_DATE } from '../engine/deps/advisories.js';
import { stripControl } from '../engine/text.js';
import { type Category, type CryptoLibrary, type Finding, type LibraryStatus, type QuantumStatus, type ScanResult, SEVERITIES, type Score, type Severity } from '../engine/types.js';
import { VERSION } from '../version.js';
import { type AssetGroup, groupAssets, groupLibraries } from './cbom.js';
import { COMPLIANCE_STYLES, complianceSection, controlList } from './compliance-html.js';
import { LIBRARY_STATUS, libraryLabel } from './dependencies.js';
import { SCRIPT, STYLES } from './html-assets.js';
import { findingPrompt } from './markdown.js';
import { coverageNotes } from './notes.js';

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

function gauge(label: string, { score, grade }: Score): string {
  const radius = 72;
  const sweep = 0.75 * 2 * Math.PI * radius;
  const color = score >= 80 ? 'var(--good)' : score >= 60 ? 'var(--medium)' : 'var(--critical)';
  const arc = (length: number, attributes: string): string =>
    `<circle cx="90" cy="90" r="${radius}" fill="none" stroke="${color}" stroke-width="12" stroke-linecap="round" stroke-dasharray="${length.toFixed(1)} 1000" transform="rotate(135 90 90)" ${attributes}/>`;
  return `<div class="gauge">
  <svg viewBox="0 0 180 160" role="img" aria-label="${escapeHtml(`${label}: grade ${grade}, ${score} out of 100`)}">
    ${arc(sweep, 'opacity="0.2"')}
    ${score > 0 ? arc((sweep * score) / 100, 'class="arc"') : ''}
    <text class="grade" x="90" y="100" text-anchor="middle">${escapeHtml(grade)}</text>
    <text class="points" x="90" y="128" text-anchor="middle">${score} of 100</text>
  </svg>
  <h2>${escapeHtml(label)}</h2>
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
    { from: start, to: 2031, label: 'Allowed', detail: 'until the end of 2030' },
    { from: 2031, to: 2036, label: 'Deprecated', detail: '2031 to 2035' },
    { from: 2036, to: end, label: 'Disallowed', detail: 'from 2036' },
  ];
  const headline =
    vulnerable > 0 ? `${plural(vulnerable, 'algorithm')} here ${vulnerable === 1 ? 'has' : 'have'} an end date` : 'No quantum-vulnerable algorithms found';
  const body =
    vulnerable > 0
      ? 'NIST retires RSA, elliptic-curve and Diffie-Hellman cryptography on this schedule, at every key size. Move key exchange first, because traffic recorded today can be decrypted later.'
      : 'NIST retires RSA, elliptic-curve and Diffie-Hellman cryptography on this schedule. None was found in the files that were analysed.';
  return `<div class="deadline">
  <h2>${headline}</h2>
  <p>${body}</p>
  <div class="timeline">
    <div class="today" style="left:${(((today - start) / (end - start)) * 100).toFixed(1)}%">Scan date</div>
    <div class="phases">${phases
      .map((phase) => `<div class="phase" style="flex:${phase.to - phase.from}"><i></i><b>${phase.label}</b><span>${phase.detail}</span></div>`)
      .join('')}</div>
  </div>
</div>`;
}

function severityCard(severity: Severity, findings: readonly Finding[]): string {
  const matches = findings.filter((finding) => finding.severity === severity);
  const security = matches.filter((finding) => finding.category === 'security').length;
  return `<button type="button" class="severity" data-severity="${severity}" aria-pressed="false">
  ${tag(severity, SEVERITY_LABEL[severity])}
  <strong>${matches.length}</strong>
  <small>${security} security, ${matches.length - security} quantum</small>
</button>`;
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
  const text = [...controls, finding.title, finding.subject, finding.file, finding.ruleId, finding.severity, finding.cwe].filter(Boolean).join(' ').toLowerCase();
  return `<tbody data-severity="${finding.severity}" data-category="${finding.category}" data-text="${escapeHtml(text)}">
<tr>
  <td>${tag(finding.severity, SEVERITY_LABEL[finding.severity])}</td>
  <td><button type="button" class="toggle" aria-expanded="false" aria-controls="detail-${index}">${escapeHtml(finding.title)}</button>${finding.subject ? `<span class="subject">${escapeHtml(finding.subject)}</span>` : ''}</td>
  <td class="where"><code>${escapeHtml(finding.file)}:${finding.line}</code></td>
  <td class="area">${CATEGORY_LABEL[finding.category]}</td>
</tr>
<tr class="detail" id="detail-${index}" hidden>
  <td colspan="4">
    ${codeBlock(finding)}
    <h3>Why it matters</h3><p>${escapeHtml(finding.why)}</p>
    ${finding.replacement ? `<h3>Move to</h3><p>${escapeHtml(finding.replacement)}</p>` : ''}
    <h3>How to fix it</h3><ol>${finding.fix.map((step) => `<li>${escapeHtml(step)}</li>`).join('')}</ol>
    ${controlList(controls)}
    ${patchBlock(finding)}
    <button type="button" class="button" data-copy="${index}">Copy fix prompt</button>
  </td>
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

function findingsSection(findings: readonly Finding[], controls: (finding: Finding) => string[]): string {
  if (findings.length === 0) {
    return '<section aria-labelledby="findings-title"><h2 id="findings-title">Findings</h2><p class="empty">Nothing to fix. No rule matched the scanned files.</p></section>';
  }
  const options = SEVERITIES.map((severity) => `<option value="${severity}">${SEVERITY_LABEL[severity]}</option>`).join('');
  return `<section aria-labelledby="findings-title">
<h2 id="findings-title">Findings</h2>
<div class="filters">
  <input id="search" type="search" placeholder="Search by file, rule or algorithm" aria-label="Search findings" autocomplete="off">
  <select id="severity" aria-label="Filter by severity"><option value="">All severities</option>${options}</select>
  <select id="category" aria-label="Filter by area"><option value="">All areas</option><option value="security">Security hygiene</option><option value="quantum">Quantum readiness</option></select>
  <output id="shown" aria-live="polite">${plural(findings.length, 'finding')}</output>
</div>
<table id="findings">
<thead><tr><th scope="col">Severity</th><th scope="col">Finding</th><th scope="col">Location</th><th scope="col">Area</th></tr></thead>
${findings.map((finding, index) => findingRow(finding, index, controls(finding))).join('\n')}
</table>
<p class="empty" id="empty" hidden>No findings match these filters. <button type="button" class="button" id="clear">Clear filters</button></p>
</section>`;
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
      : `<table id="cbom">
<thead><tr><th scope="col">Algorithm</th><th scope="col">Status</th><th scope="col">Used for</th><th scope="col">Move to</th><th scope="col">Locations</th></tr></thead>
<tbody>${groups.map(assetRow).join('\n')}</tbody>
</table>`;
  return `<section aria-labelledby="cbom-title"><h2 id="cbom-title">Cryptographic bill of materials</h2><p class="muted" style="margin:6px 0 14px">${summary}</p>${table}</section>`;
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
  return `<section aria-labelledby="deps-title"><h2 id="deps-title">Crypto dependencies</h2><p class="muted" style="margin:6px 0 14px">${plural(groups.length, 'cryptographic package')} in the dependency manifests, ${replace} to replace. Advisory data from ${ADVISORIES_DATE}.</p><table id="deps">
<thead><tr><th scope="col">Package</th><th scope="col">Status</th><th scope="col">Provides</th><th scope="col">Move to</th><th scope="col">Declared in</th></tr></thead>
<tbody>${rows.join('\n')}</tbody>
</table></section>`;
}

/** One self-contained page: no external files, no network access, and no script except the one hashed below. */
export function buildHtml(result: ScanResult, plan: string): string {
  const { scores, coverage, compliance } = result;
  const findings = compliance ? evidenceOf(result) : result.findings;
  const now = new Date(result.scannedAt);
  const groups = groupAssets(result.assets);
  const notes = coverageNotes(result);
  const hasFindings = findings.length > 0;
  const scriptHash = createHash('sha256').update(SCRIPT).digest('base64');
  const policy = `default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${scriptHash}'; base-uri 'none'; form-action 'none'`;
  const date = `${result.scannedAt.slice(0, 10)} at ${result.scannedAt.slice(11, 16)} UTC`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${policy}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>QrypSol report: ${escapeHtml(result.target)}</title>
<style>${STYLES}${compliance ? COMPLIANCE_STYLES : ''}</style>
</head>
<body>
<header class="top">
  <div>
    <h1>QrypSol report for ${escapeHtml(result.target)}</h1>
    <p class="muted">${plural(coverage.filesScanned, 'file')} scanned on ${date}. Detected secrets are redacted.</p>
  </div>
  ${hasFindings ? '<button type="button" class="button primary" data-copy="plan">Copy full fix plan</button>' : ''}
</header>
<main>
  <div class="overview">
    <div class="gauges">${gauge('Security hygiene', scores.security)}${gauge('Quantum readiness', scores.quantum)}</div>
    ${deadline(result, groups)}
  </div>
  ${hasFindings ? `<div class="severities">${SEVERITIES.map((severity) => severityCard(severity, findings)).join('')}</div>` : ''}
  ${notes.length > 0 ? `<div class="notes">${notes.map((note) => `<p>${escapeHtml(note)}</p>`).join('')}</div>` : ''}
  ${compliance ? complianceSection(compliance) : ''}
  ${findingsSection(findings, (finding) => (compliance ? controlLabels(finding, compliance, now) : []))}
  ${cbomSection(groups)}
  ${dependencySection(result.libraries)}
</main>
<footer>Made by QrypSol ${escapeHtml(VERSION)} on this machine. This page works offline and sends nothing.</footer>
<p class="sr" id="status" role="status"></p>
${
  hasFindings
    ? `<script type="application/json" id="prompts">${embedJson({ plan, findings: findings.map(findingPrompt) })}</script>
<script>${SCRIPT}</script>`
    : ''
}
</body>
</html>
`;
}
