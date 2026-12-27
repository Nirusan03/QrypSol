export const STYLES = `
:root {
  color-scheme: dark;
  --page: #10151f;
  --surface: #181f2c;
  --raised: #212a3a;
  --line: #2e3a4e;
  --ink: #e9eef6;
  --ink-2: #a3b0c4;
  --accent: #8ba8f8;
  --critical: #e5484d;
  --high: #f18a59;
  --medium: #fbb315;
  --low: #7f9bd1;
  --good: #2fbf4a;
  --sans: system-ui, -apple-system, "Segoe UI", sans-serif;
  --mono: ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink); font: 15px/1.55 var(--sans); }
main, .top { max-width: 1180px; margin: 0 auto; padding: 0 28px; }
h1, h2, h3, p { margin: 0; }
h1 { font-size: 26px; line-height: 1.2; font-weight: 650; letter-spacing: -0.01em; overflow-wrap: anywhere; }
h2 { font-size: 20px; line-height: 1.3; font-weight: 640; }
code, pre { font-family: var(--mono); font-size: 13px; }
button, input, select { font: inherit; color: inherit; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.muted { color: var(--ink-2); }
.sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }

.top { display: flex; flex-wrap: wrap; gap: 16px 24px; align-items: flex-end; justify-content: space-between; padding-top: 36px; padding-bottom: 28px; }
.top p { margin-top: 6px; }
.button { border: 1px solid var(--line); background: var(--raised); border-radius: 8px; padding: 8px 14px; cursor: pointer; white-space: nowrap; }
.button:hover { border-color: var(--accent); }
.button.primary { background: var(--accent); border-color: var(--accent); color: #0d1424; font-weight: 600; }
.button.primary:hover { background: #a5bcfb; }

.overview { display: grid; grid-template-columns: auto 1fr; background: var(--surface); border-radius: 14px; }
.gauges { display: flex; gap: 12px; padding: 26px 28px; }
.gauge { width: 176px; text-align: center; }
.gauge svg { display: block; width: 100%; height: auto; }
.gauge .grade { font: 650 46px/1 var(--sans); fill: var(--ink); }
.gauge .points { font: 14px/1 var(--sans); fill: var(--ink-2); }
.gauge h2 { font-size: 16px; margin-top: 2px; }
.arc { animation: sweep 0.9s cubic-bezier(0.2, 0.7, 0.2, 1) both; }
@keyframes sweep { from { stroke-dasharray: 0 1000; } }
.deadline { padding: 30px 32px 28px; border-left: 1px solid var(--line); display: flex; flex-direction: column; justify-content: center; }
.deadline p { margin-top: 8px; max-width: 62ch; color: var(--ink-2); }
.timeline { position: relative; margin-top: 44px; }
.phases { display: flex; gap: 2px; }
.phase { min-width: 0; }
.phase i { display: block; height: 10px; }
.phase:first-child i { border-radius: 4px 0 0 4px; background: #4d5d78; }
.phase:nth-child(2) i { background: var(--medium); }
.phase:last-child i { border-radius: 0 4px 4px 0; background: var(--critical); }
.phase b { display: block; margin-top: 8px; font-weight: 600; font-size: 14px; }
.phase span { display: block; font-size: 13px; color: var(--ink-2); }
.today { position: absolute; top: -26px; bottom: auto; height: 42px; border-left: 2px solid var(--ink); padding-left: 7px; font-size: 13px; line-height: 1; white-space: nowrap; }

.severities { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-top: 12px; }
.severity { text-align: left; background: var(--surface); border: 1px solid transparent; border-radius: 10px; padding: 16px 18px; cursor: pointer; }
.severity:hover { border-color: var(--line); }
.severity[aria-pressed="true"] { border-color: var(--accent); background: var(--raised); }
.severity strong { display: block; font-size: 32px; line-height: 1.15; font-weight: 640; margin: 6px 0 2px; }
.severity small { font-size: 13px; color: var(--ink-2); }
.tag { display: inline-flex; align-items: center; gap: 7px; white-space: nowrap; }
.tag svg { width: 13px; height: 13px; flex: none; }

.notes { margin-top: 12px; padding: 14px 18px; background: var(--surface); border-radius: 10px; border-left: 3px solid var(--medium); }
.notes p + p { margin-top: 6px; }

section { margin-top: 44px; }
.filters { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin: 16px 0 10px; }
.filters input, .filters select { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 8px 12px; height: 40px; }
.filters input { flex: 1 1 260px; min-width: 0; }
.filters input::placeholder { color: var(--ink-2); }
.filters output { color: var(--ink-2); font-variant-numeric: tabular-nums; }

table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-weight: 500; font-size: 13px; color: var(--ink-2); padding: 8px 12px; border-bottom: 1px solid var(--line); }
td { padding: 11px 12px; vertical-align: top; border-bottom: 1px solid var(--line); }
#findings tbody.open tr:first-child td { border-bottom-color: transparent; }
#findings tbody tr:first-child { cursor: pointer; }
#findings tbody tr:first-child:hover td { background: var(--surface); }
.toggle { background: none; border: 0; padding: 0; text-align: left; cursor: pointer; font-weight: 560; display: inline-flex; gap: 9px; }
.toggle::before { content: ""; flex: none; width: 7px; height: 7px; margin-top: 7px; border-right: 2px solid var(--ink-2); border-bottom: 2px solid var(--ink-2); transform: rotate(-45deg); transition: transform 0.15s; }
.open .toggle::before { transform: rotate(45deg); }
.subject { display: block; margin-left: 16px; color: var(--ink-2); font-size: 14px; overflow-wrap: anywhere; }
.where { overflow-wrap: anywhere; }
.area { white-space: nowrap; color: var(--ink-2); }
.detail > td { padding: 2px 12px 24px 28px; }
.detail h3 { font-size: 14px; font-weight: 600; margin: 16px 0 4px; }
.detail p, .detail ol { max-width: 78ch; }
.detail ol { margin: 0; padding-left: 20px; }
.detail li + li { margin-top: 4px; }
.detail .button { margin-top: 18px; }
.code { margin: 6px 0 0; background: #0b1018; border-radius: 8px; padding: 10px 0; overflow-x: auto; line-height: 1.6; }
.code span { display: block; padding: 0 16px; white-space: pre; min-width: max-content; }
.code i { display: inline-block; min-width: 3ch; margin-right: 16px; text-align: right; font-style: normal; color: #6f7e96; user-select: none; }
.code .hit { background: rgba(139, 168, 248, 0.16); box-shadow: inset 3px 0 0 var(--accent); }
.code .add { color: #7ddc8d; }
.code .del { color: #ff9a9d; }
.empty { padding: 36px 12px; text-align: center; color: var(--ink-2); }
.empty .button { margin-left: 10px; }

.places { margin: 0; padding: 0; list-style: none; overflow-wrap: anywhere; }
.places + details summary { cursor: pointer; color: var(--accent); font-size: 14px; }
#cbom td:nth-child(4), #deps td:nth-child(4) { max-width: 300px; }
footer { max-width: 1180px; margin: 56px auto 0; padding: 20px 28px 44px; color: var(--ink-2); font-size: 14px; }
[hidden] { display: none !important; }

@media (max-width: 960px) {
  .overview { grid-template-columns: 1fr; }
  .gauges { justify-content: center; }
  .deadline { border-left: 0; border-top: 1px solid var(--line); }
}
@media (max-width: 720px) {
  main, .top, footer { padding-left: 16px; padding-right: 16px; }
  .severities { grid-template-columns: repeat(2, 1fr); }
  .gauges { padding: 20px 12px; }
  .gauge { width: 46%; max-width: 176px; }
  .deadline { padding: 24px 18px; }
  .phase span { display: none; }
  thead { display: none; }
  table, tbody, tr, td { display: block; width: 100%; }
  td { border: 0; padding: 3px 0; }
  tbody tr { padding: 12px 0; border-bottom: 1px solid var(--line); }
  #findings tbody.open tr:first-child { border-bottom-color: transparent; }
  .detail > td { padding: 0; }
  .area { display: none; }
  #cbom td:nth-child(4), #deps td:nth-child(4) { max-width: none; }
}
@media (prefers-reduced-motion: reduce) {
  .arc { animation: none; }
  .toggle::before { transition: none; }
}
@media print {
  .filters, .button { display: none; }
}
`;

/** Runs in the browser. Only reads text that the page already contains, and makes no requests. */
export const SCRIPT = `
(() => {
  const data = JSON.parse(document.getElementById('prompts').textContent);
  const rows = [...document.querySelectorAll('#findings tbody[data-severity]')];
  const cards = [...document.querySelectorAll('.severity')];
  const search = document.getElementById('search');
  const severity = document.getElementById('severity');
  const category = document.getElementById('category');
  const shown = document.getElementById('shown');
  const empty = document.getElementById('empty');
  const status = document.getElementById('status');

  const apply = () => {
    const words = search.value.toLowerCase().split(/\\s+/).filter(Boolean);
    let visible = 0;
    for (const row of rows) {
      const match =
        (!severity.value || row.dataset.severity === severity.value) &&
        (!category.value || row.dataset.category === category.value) &&
        words.every((word) => row.dataset.text.includes(word));
      row.hidden = !match;
      if (match) visible++;
    }
    shown.textContent = visible === rows.length ? rows.length + (rows.length === 1 ? ' finding' : ' findings') : visible + ' of ' + rows.length + ' findings';
    empty.hidden = visible > 0;
    for (const card of cards) card.setAttribute('aria-pressed', String(card.dataset.severity === severity.value));
  };

  const toggle = (row) => {
    const open = row.classList.toggle('open');
    row.querySelector('.toggle').setAttribute('aria-expanded', String(open));
    row.querySelector('.detail').hidden = !open;
  };

  const write = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      const area = document.createElement('textarea');
      area.value = text;
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.append(area);
      area.select();
      const done = document.execCommand('copy');
      area.remove();
      return done;
    }
  };

  document.addEventListener('click', async (event) => {
    const copy = event.target.closest('[data-copy]');
    if (copy) {
      const label = copy.dataset.label || (copy.dataset.label = copy.textContent);
      const done = await write(copy.dataset.copy === 'plan' ? data.plan : data.findings[copy.dataset.copy]);
      copy.textContent = done ? 'Copied' : 'Copy failed';
      status.textContent = done ? 'Copied to the clipboard' : 'Copy failed. Open the Markdown plan instead.';
      setTimeout(() => { copy.textContent = label; }, 1600);
      return;
    }
    const card = event.target.closest('.severity');
    if (card) {
      severity.value = severity.value === card.dataset.severity ? '' : card.dataset.severity;
      apply();
      return;
    }
    if (event.target.closest('#clear')) {
      search.value = severity.value = category.value = '';
      apply();
      search.focus();
      return;
    }
    const head = event.target.closest('#findings tbody[data-severity] > tr:first-child');
    if (head && !String(getSelection())) toggle(head.parentElement);
  });
  search.addEventListener('input', apply);
  severity.addEventListener('change', apply);
  category.addEventListener('change', apply);
})();
`;
