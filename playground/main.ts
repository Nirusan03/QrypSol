import type { Finding, Score, Severity } from '../src/engine/types.js';
import { topicFor, URGENCY } from '../src/explain/index.js';
import { findingPrompt } from '../src/reporters/markdown.js';
import { analyze, FILE_TYPES, guessType, type Report } from './engine.js';
import { PRESETS } from './presets.js';

const MAX_LENGTH = 200_000;
const TYPING_PAUSE_MS = 200;
const SVG = 'http://www.w3.org/2000/svg';
const LABEL: Record<Severity, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' };
/** Each level has its own shape, so severity never depends on colour alone. */
const SHAPE: Record<Severity, string> = { CRITICAL: 'M4 0h6l4 4v6l-4 4H4l-4-4V4z', HIGH: 'M7 1l7 12H0z', MEDIUM: 'M7 0l7 7-7 7-7-7z', LOW: 'M7 1.5a5.5 5.5 0 1 0 0 11a5.5 5.5 0 1 0 0-11zm0 3a2.5 2.5 0 1 1 0 5a2.5 2.5 0 1 1 0-5z' };
const STATUS = { vulnerable: 'Quantum-vulnerable', weak: 'Weak today', 'quantum-safe': 'Quantum-safe' };

const $ = <T extends HTMLElement = HTMLElement>(id: string): T => document.getElementById(id) as T;
const code = $<HTMLTextAreaElement>('code');
const type = $<HTMLSelectElement>('type');
const copyPrompt = $<HTMLButtonElement>('copy-prompt');
const copyCbom = $<HTMLButtonElement>('copy-cbom');
const presets = [...document.querySelectorAll<HTMLButtonElement>('[data-preset]')];

type Child = Node | string;
/** Text only ever becomes a text node, so pasted markup stays text. */
function element(name: string, attributes: Record<string, string> = {}, ...children: Child[]): HTMLElement {
  const node = document.createElement(name);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  node.append(...children);
  return node;
}
function drawing(name: string, attributes: Record<string, string>, ...children: Child[]): SVGElement {
  const node = document.createElementNS(SVG, name);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  node.append(...children);
  return node;
}

const LETTERS = ['F', 'D', 'C', 'B', 'A'];
/** The grade on a ruler from 0 to 100, like in the report. */
function gradeRuler(label: string, { score, grade }: Score): HTMLElement {
  const ruler = element(
    'div',
    { class: 'ruler', role: 'img', 'aria-label': `${label}: grade ${grade}, ${score} out of 100` },
    element('div', { class: 'track' }, element('i')),
    element('b', { class: 'mark' }),
    element('div', { class: 'bands' }, ...LETTERS.map((letter) => element('span', grade.startsWith(letter) ? { class: 'on' } : {}, letter))),
  );
  const node = element('div', { class: `grade ${score >= 80 ? 'good' : score >= 60 ? 'fair' : 'poor'}` }, element('p', {}, label, element('strong', { 'aria-hidden': 'true' }, grade)), ruler);
  node.style.setProperty('--score', `${score}%`);
  return node;
}

async function copy(button: HTMLElement, text: string): Promise<void> {
  const label = button.dataset['label'] ?? (button.textContent as string);
  button.dataset['label'] = label;
  let message = 'Copied';
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    message = 'The browser blocked copying';
  }
  button.textContent = message;
  $('status').textContent = message;
  setTimeout(() => {
    button.textContent = label;
    $('status').textContent = '';
  }, 1800);
}

const lineOf = (number: number): HTMLElement | undefined => $('mirror').children[number - 1] as HTMLElement | undefined;

function showLine(line: number): void {
  for (const current of document.querySelectorAll('.current')) current.classList.remove('current');
  const target = lineOf(line);
  if (!target) return;
  target.classList.add('current');
  const view = $('scroll');
  view.scrollTop = target.offsetTop - view.clientHeight / 2;
}

function findingItem(finding: Finding): HTMLElement {
  const topic = topicFor(finding.ruleId);
  const button = element('button', { type: 'button', class: 'link copy-one' }, 'Copy prompt for this one');
  button.addEventListener('click', () => void copy(button, findingPrompt(finding)));
  const details = element(
    'details',
    {},
    element(
      'summary',
      {},
      element('span', { class: `tag ${finding.severity.toLowerCase()}` }, drawing('svg', { viewBox: '0 0 14 14', 'aria-hidden': 'true' }, drawing('path', { d: SHAPE[finding.severity] })), LABEL[finding.severity]),
      element('span', { class: 'title' }, finding.title, ...(finding.subject ? [' ', element('span', { class: 'subject' }, finding.subject)] : [])),
      element('span', { class: 'at' }, `line ${finding.line}`),
    ),
    element(
      'div',
      { class: 'more' },
      ...(topic ? [element('p', {}, topic.what), element('h3', {}, 'What can happen'), element('p', {}, topic.harm), element('h3', {}, URGENCY[topic.urgency]), element('p', {}, topic.timing)] : [element('p', {}, finding.why)]),
      element('h3', {}, 'How to fix it'),
      element('ol', {}, ...finding.fix.map((step) => element('li', {}, step))),
      ...(finding.replacement ? [element('p', {}, element('b', {}, 'Move to: '), finding.replacement)] : []),
      button,
    ),
  ) as HTMLDetailsElement;
  details.addEventListener('toggle', () => {
    if (details.open) showLine(finding.line);
  });
  return element('li', {}, details);
}

function drawLines(findings: readonly Finding[]): void {
  const worst = new Map<number, Severity>();
  // Findings come sorted, so the first one for a line is the most severe.
  for (const { line, severity } of findings) if (!worst.has(line)) worst.set(line, severity);
  const lines = code.value.split('\n');
  $('mirror').replaceChildren(...lines.map((text, index) => element('div', { class: worst.has(index + 1) ? `hit ${worst.get(index + 1)?.toLowerCase()}` : '' }, text || ' ')));
}

function summarize(report: Report): string {
  const { findings, parseFailed } = report;
  const note = parseFailed ? ' The code has a syntax error, so only simple rules could run.' : '';
  if (findings.length === 0) return `No problems found.${note}`;
  const lines = new Set(findings.map(({ line }) => line)).size;
  return `${findings.length} ${findings.length === 1 ? 'problem' : 'problems'} on ${lines} ${lines === 1 ? 'line' : 'lines'}.${note}`;
}

let report: Report | undefined;
function update(): void {
  const text = code.value;
  const isTooLong = text.length > MAX_LENGTH;
  const isEmpty = text.trim() === '';
  report = isTooLong || isEmpty ? undefined : analyze(type.value, text);
  if (isTooLong) $('mirror').replaceChildren();
  else drawLines(report?.findings ?? []);
  $('sheet').classList.toggle('long', isTooLong);
  $('grades').replaceChildren(...(report ? [gradeRuler('Security hygiene', report.scores.security), gradeRuler('Quantum readiness', report.scores.quantum)] : []));
  $('findings').replaceChildren(...(report?.findings ?? []).map(findingItem));
  $('summary').textContent = report
    ? summarize(report)
    : isEmpty
      ? 'Paste code on the left, or pick an example.'
      : `This page checks up to ${MAX_LENGTH.toLocaleString('en')} characters. Use the command line tool for larger files and whole projects.`;
  copyPrompt.disabled = !report?.prompt;
  copyCbom.disabled = !report;
  $('cbom').textContent = report?.cbom ?? '';
  const algorithms = report?.algorithms ?? [];
  $('algorithms').replaceChildren(
    ...algorithms.map(({ name, status, locations }) =>
      element('tr', {}, element('th', { scope: 'row' }, name), element('td', { class: status }, STATUS[status]), element('td', {}, locations.map(({ line }) => line).join(', '))),
    ),
  );
  $('no-algorithms').hidden = algorithms.length > 0;
  $('algorithm-table').hidden = algorithms.length === 0;
}

function press(id: string | null): void {
  for (const button of presets) button.setAttribute('aria-pressed', String(button.dataset['preset'] === id));
}

for (const button of presets) {
  button.addEventListener('click', () => {
    const preset = PRESETS.find(({ id }) => id === button.dataset['preset']);
    if (!preset) return;
    press(preset.id);
    button.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    type.value = preset.type;
    code.value = preset.code;
    $('scroll').scrollTo(0, 0);
    update();
  });
}

let timer: ReturnType<typeof setTimeout> | undefined;
let before = '';
code.addEventListener('beforeinput', () => {
  before = code.selectionEnd - code.selectionStart === code.value.length ? '' : code.value;
});
code.addEventListener('input', () => {
  press(null);
  // The editor grows at once. The marks move to their new lines after the pause.
  if (code.value.length <= MAX_LENGTH) drawLines(report?.findings ?? []);
  clearTimeout(timer);
  timer = setTimeout(() => {
    // Someone who edits an example keeps its type. New text gets its own.
    const isNew = before === '' || code.value.slice(0, 40) !== before.slice(0, 40);
    if (isNew) type.value = guessType(code.value) ?? type.value;
    before = code.value;
    update();
  }, TYPING_PAUSE_MS);
});
type.addEventListener('change', update);
$('clear').addEventListener('click', () => {
  press(null);
  code.value = '';
  before = '';
  update();
  code.focus();
});
copyPrompt.addEventListener('click', () => void copy(copyPrompt, report?.prompt ?? ''));
copyCbom.addEventListener('click', () => void copy(copyCbom, report?.cbom ?? ''));

type.replaceChildren(...Object.entries(FILE_TYPES).map(([value, { label }]) => element('option', { value }, label)));
presets[0]?.click();
