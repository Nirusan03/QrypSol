import { type ControlStatus, type FrameworkResult, type Posture, POSTURE_NOTE } from '../compliance/posture.js';
import { severityText, STATUS_WORD, summaryText } from './compliance.js';
import { escapeHtml, plural, tag } from './html.js';

const STATUS_SHAPE: Record<ControlStatus, string> = { pass: 'quantum-safe', warn: 'MEDIUM', fail: 'CRITICAL', 'not-assessed': 'none' };

export const COMPLIANCE_STYLES = `
.controls { margin: 0; padding: 0; list-style: none; }
.framework { background: var(--surface); border-radius: 10px; padding: 0 18px; margin-top: 10px; }
.framework[open] { padding-bottom: 8px; }
.framework > summary { display: flex; flex-wrap: wrap; gap: 4px 14px; align-items: baseline; padding: 14px 0; cursor: pointer; }
.framework > summary::before { content: ""; flex: none; align-self: center; width: 7px; height: 7px; border-right: 2px solid var(--ink-2); border-bottom: 2px solid var(--ink-2); transform: rotate(-45deg); }
.framework[open] > summary::before { transform: rotate(45deg); }
.framework > summary::-webkit-details-marker { display: none; }
.framework h3 { font-size: 16px; font-weight: 600; }
.framework tr:last-child td { border-bottom: 0; }
.framework td:first-child { width: 34%; }
.framework td details summary { cursor: pointer; color: var(--brand, var(--accent)); font-size: 14px; }
@media (max-width: 720px) { .framework td:first-child { width: auto; } }
`;

function frameworkTable(framework: FrameworkResult, isOpen: boolean): string {
  const rows = framework.controls.map(
    ({ id, title, scope, status, total, counts, rules }) => `<tr>
  <td><strong>${escapeHtml(id)}</strong><br><span class="muted">${escapeHtml(title)}</span></td>
  <td>${tag(STATUS_SHAPE[status], STATUS_WORD[status])}</td>
  <td>${total === 0 ? '<span class="muted">None</span>' : `${plural(total, 'finding')}<br><span class="muted">${severityText(counts)}</span>`}</td>
  <td class="muted">${escapeHtml(scope)}${rules.length > 0 ? `<details><summary>${plural(rules.length, 'rule')}</summary><ul class="places">${rules.map((rule) => `<li><code>${escapeHtml(rule)}</code></li>`).join('')}</ul></details>` : ''}</td>
</tr>`,
  );
  return `<details class="framework"${isOpen ? ' open' : ''}><summary><h3>${escapeHtml(framework.label)}</h3><span class="muted">${summaryText(framework)}</span></summary>
<table>
<thead><tr><th scope="col">Control</th><th scope="col">Result</th><th scope="col">Findings</th><th scope="col">What was checked</th></tr></thead>
<tbody>${rows.join('\n')}</tbody>
</table></details>`;
}

/** The controls of each framework. Only a single framework starts open. */
export const complianceSection = ({ frameworks }: Posture): string =>
  `<section aria-labelledby="compliance-title"><h2 id="compliance-title">Compliance</h2><p class="muted" style="margin:6px 0 14px">${POSTURE_NOTE}</p>${frameworks.map((framework) => frameworkTable(framework, frameworks.length === 1)).join('\n')}</section>`;

/** The controls that one finding belongs to, for its details. Empty without --compliance. */
export const controlList = (controls: readonly string[]): string =>
  controls.length === 0 ? '' : `<h3>Compliance</h3><ul class="controls">${controls.map((control) => `<li>${escapeHtml(control)}</li>`).join('')}</ul>`;
