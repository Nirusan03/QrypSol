import { themeCss } from '../ui/theme.js';

/** Colours come from the theme only. A test fails when one is written here. */
export const STYLES = `
${themeCss()}
* { box-sizing: border-box; }
html { scroll-padding-top: 64px; }
body { margin: 0; background: var(--page); color: var(--ink); font: 15px/1.6 var(--sans); -webkit-text-size-adjust: 100%; }
/* Full width for the colour, while the content keeps the width of the page. */
.top, nav, main, footer { padding-inline: max(28px, calc((100% - 1180px) / 2)); }
h1, h2, h3, p { margin: 0; }
h1 { font-size: 32px; line-height: 1.2; font-weight: 680; letter-spacing: -0.015em; overflow-wrap: anywhere; }
h2 { font-size: 21px; line-height: 1.3; font-weight: 660; letter-spacing: -0.005em; }
h3 { font-size: 15px; line-height: 1.4; font-weight: 640; }
code, pre { font-family: var(--mono); font-size: 13px; }
button, input, select { font: inherit; color: inherit; }
a { color: var(--brand); }
summary { cursor: pointer; }
:focus-visible { outline: 2px solid var(--brand); outline-offset: 2px; border-radius: 4px; }
.muted { color: var(--ink-2); }
.sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
.lead { margin: 4px 0 16px; max-width: 75ch; }
.panel { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; }

.top { background: var(--rail); color: var(--rail-ink); padding-block: 18px 34px; }
.top :focus-visible { outline-color: var(--rail-ink); }
.top p { margin-top: 8px; max-width: 68ch; font-size: 17px; line-height: 1.5; }
.top p.muted, .top p + p { color: var(--rail-ink-2); font-size: 14px; }
.brand { display: flex; align-items: center; gap: 10px; font-size: 17px; font-weight: 650; letter-spacing: -0.01em; }
.themes { margin-left: auto; display: flex; gap: 2px; padding: 3px; border-radius: 9px; background: var(--rail-on); }
.themes button { width: 32px; height: 28px; display: grid; place-items: center; border: 0; border-radius: 6px; background: none; color: var(--rail-ink-2); cursor: pointer; }
.themes button:hover { color: var(--rail-ink); }
.themes [aria-pressed="true"] { background: var(--rail); color: var(--rail-ink); }
.themes svg { width: 16px; height: 16px; fill: none; stroke: currentColor; stroke-width: 1.4; stroke-linecap: round; stroke-linejoin: round; }
.intro { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 20px 32px; margin-top: 34px; }

.button { border: 1px solid var(--edge); background: var(--surface); color: var(--ink); border-radius: 8px; padding: 7px 14px; font-weight: 550; cursor: pointer; white-space: nowrap; }
.button:hover { border-color: var(--brand); color: var(--brand); }
.top .button { border-color: transparent; background: var(--rail-ink); color: var(--rail); padding: 9px 18px; font-weight: 620; }
.top .button:hover { background: var(--rail-ink-2); color: var(--rail); }

nav { position: sticky; top: 0; z-index: 2; display: flex; gap: 28px; overflow-x: auto; background: var(--surface); border-bottom: 1px solid var(--line); }
nav a { padding: 13px 0 11px; border-bottom: 2px solid transparent; color: var(--ink-2); text-decoration: none; white-space: nowrap; font-weight: 550; }
nav a:hover, nav a[aria-current] { color: var(--ink); border-color: var(--brand); }

main { padding-top: 28px; }
section { margin-top: 48px; }

.overview { display: grid; grid-template-columns: 1fr 1fr; }
.overview > * { padding: 28px 30px; }
.grades { display: grid; gap: 30px; align-content: center; }
.grade { display: grid; grid-template-columns: 1fr auto; column-gap: 20px; }
.grade p { grid-column: 1; font-size: 14px; }
.letter { grid-column: 2; grid-row: 1 / span 2; align-self: center; font-size: 40px; line-height: 1; font-weight: 700; color: var(--tone); }
.grade .ruler { grid-column: 1 / -1; margin-top: 14px; }
.points { grid-column: 1 / -1; font-size: 13px; color: var(--ink-2); font-variant-numeric: tabular-nums; }
.ruler { position: relative; }
.track, .phases i { height: 8px; border-radius: 4px; background: var(--line); }
.track i { display: block; height: 100%; border-radius: 4px; background: var(--tone); }
.mark { position: absolute; top: -5px; width: 4px; height: 18px; margin-left: -2px; border-radius: 2px; background: var(--ink); box-shadow: 0 0 0 2px var(--surface); }
.bands { display: flex; margin-top: 7px; font-size: 13px; color: var(--ink-3); }
.bands span { border-left: 1px solid var(--line); padding-left: 6px; line-height: 1.3; }
.bands .on { color: var(--ink); font-weight: 650; }
.deadline { border-left: 1px solid var(--line); display: flex; flex-direction: column; justify-content: center; }
.deadline h3 { font-size: 17px; }
.deadline p { margin-top: 6px; max-width: 62ch; }
.deadline .ruler { margin-top: 50px; }
.mark span { position: absolute; bottom: 24px; left: 0; font-size: 13px; font-weight: 600; white-space: nowrap; }
.phases { display: flex; gap: 3px; }
.phases > div { min-width: 0; font-size: 14px; line-height: 1.4; }
.phases i { display: block; margin-bottom: 9px; }
.phases .deprecated i { background: var(--medium); }
.phases .disallowed i { background: var(--critical); }
.phases strong { display: block; font-weight: 600; }
.phases span { font-size: 13px; }

.notes { margin-top: 14px; padding: 14px 18px; border-radius: 10px; background: var(--brand-soft); }
.notes p + p { margin-top: 6px; }
.tag { display: inline-flex; align-items: center; gap: 7px; white-space: nowrap; }
.tag svg { width: 13px; height: 13px; flex: none; }

.start { margin: 14px 0 0; padding: 0; list-style: none; counter-reset: step; }
.start li { display: grid; grid-template-columns: 34px 1fr auto; gap: 6px 18px; align-items: start; padding: 18px 0; border-top: 1px solid var(--line); counter-increment: step; }
.start li:last-child { border-bottom: 1px solid var(--line); }
.start li::before { content: counter(step); font-size: 22px; line-height: 1.15; font-weight: 680; color: var(--brand); }
.start h3 { font-size: 16px; }
.start p { margin-top: 4px; max-width: 78ch; }
.start .tag { margin-right: 14px; color: var(--ink); }
.start code { overflow-wrap: anywhere; }

.filters { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 12px; }
.filters input, .filters select { height: 38px; padding: 0 12px; border: 1px solid var(--edge); border-radius: 8px; background: var(--surface); }
.filters input { flex: 1 1 240px; min-width: 0; }
.filters output { color: var(--ink-2); font-size: 14px; font-variant-numeric: tabular-nums; }
.filters input::placeholder { color: var(--ink-3); }
.chips { display: flex; flex-wrap: wrap; gap: 6px; }
.chips button { display: inline-flex; align-items: center; gap: 8px; height: 38px; padding: 0 13px; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); cursor: pointer; }
.chips button:hover { border-color: var(--edge); }
.chips b { font-weight: 600; font-variant-numeric: tabular-nums; color: var(--ink-2); }
.chips [aria-pressed="true"] { border-color: var(--brand); background: var(--brand-soft); box-shadow: inset 0 0 0 1px var(--brand); }
.chips [aria-pressed="true"] b { color: var(--ink); }

table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-weight: 550; font-size: 13px; color: var(--ink-2); padding: 10px 16px; border-bottom: 1px solid var(--line); }
td { padding: 12px 16px; vertical-align: top; border-bottom: 1px solid var(--line); }
table > :last-child > tr:last-child > td { border-bottom: 0; }
#list tbody.open tr:first-child td { border-bottom-color: transparent; }
#list tbody tr:first-child { cursor: pointer; }
#list tbody tr:first-child:hover td, #list tbody.open tr:first-child td { background: var(--sunken); }
.toggle { background: none; border: 0; padding: 0; text-align: left; cursor: pointer; font-weight: 580; display: inline-flex; gap: 9px; }
.toggle::before { content: ""; flex: none; width: 7px; height: 7px; margin-top: 8px; border-right: 2px solid var(--ink-3); border-bottom: 2px solid var(--ink-3); transform: rotate(-45deg); transition: transform 0.15s; }
.open .toggle::before { transform: rotate(45deg); }
.subject { display: block; margin-left: 16px; color: var(--ink-2); font-size: 14px; overflow-wrap: anywhere; }
.where { overflow-wrap: anywhere; }
.area { white-space: nowrap; color: var(--ink-2); }
.detail > td { padding: 6px 28px 30px 32px; }
.split { display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr); gap: 36px; }
.detail h3 { margin: 20px 0 3px; }
.detail p, .detail ol { max-width: 72ch; }
.detail ol { margin: 0; padding-left: 20px; }
.detail li + li { margin-top: 4px; }
.about { padding-left: 36px; border-left: 1px solid var(--line); }
.about h3:first-child { margin-top: 12px; }
.about p + p { margin-top: 8px; }
.about details { margin-top: 16px; }
.about summary { color: var(--brand); font-weight: 550; }
.example { margin-top: 12px; font-size: 14px; }
.actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; margin-top: 22px; }
.actions .muted { font-size: 14px; }
.code { margin: 12px 0 0; background: var(--sunken); border: 1px solid var(--line); border-radius: 8px; padding: 10px 0; overflow-x: auto; line-height: 1.6; }
.example + .code { margin-top: 5px; }
.code span { display: block; padding: 0 16px; white-space: pre; min-width: max-content; }
.code i { display: inline-block; min-width: 3ch; margin-right: 16px; text-align: right; font-style: normal; color: var(--ink-3); user-select: none; }
.code .hit { background: var(--brand-soft); box-shadow: inset 3px 0 0 var(--brand); }
.code .add { color: var(--good); }
.code .del { color: var(--critical); }
.empty { padding: 36px 12px; text-align: center; color: var(--ink-2); }
.empty .button { margin-left: 10px; }

.places { margin: 0; padding: 0; list-style: none; overflow-wrap: anywhere; }
td summary { color: var(--brand); font-size: 14px; }
#cbom-list td:nth-child(4), #deps-list td:nth-child(4) { max-width: 300px; }

.guide details + details { border-top: 1px solid var(--line); }
.guide summary { padding: 14px 20px; font-weight: 600; }
.guide summary::marker { color: var(--ink-3); }
.guide p { padding: 0 20px 0 37px; max-width: 80ch; }
.guide p + p { margin-top: 8px; }
.guide p:last-child { padding-bottom: 18px; }

footer { margin-top: 56px; padding-block: 20px 44px; color: var(--ink-2); font-size: 14px; }
[hidden] { display: none !important; }

@media (max-width: 960px) {
  .overview, .split { grid-template-columns: 1fr; }
  .deadline { border-left: 0; border-top: 1px solid var(--line); }
  .about { padding: 0; border: 0; border-top: 1px solid var(--line); }
  .split { gap: 20px; }
}
@media (max-width: 720px) {
  .top, nav, main, footer { padding-inline: 16px; }
  h1 { font-size: 26px; }
  .overview > * { padding: 22px 18px; }
  .phases .muted { display: none; }
  .start li { grid-template-columns: 26px 1fr; }
  .start .button { grid-column: 2; justify-self: start; margin-top: 6px; }
  thead { display: none; }
  table, tbody, tr, td { display: block; width: 100%; }
  td { border: 0; padding: 3px 16px; }
  tbody tr { padding: 12px 0; border-bottom: 1px solid var(--line); }
  table > :last-child > tr:last-child { border-bottom: 0; }
  #list tbody.open tr:first-child { border-bottom-color: transparent; }
  .detail > td { padding: 0 16px; }
  .area { display: none; }
  #cbom-list td:nth-child(4), #deps-list td:nth-child(4) { max-width: none; }
}
@media (prefers-reduced-motion: reduce) {
  .toggle::before { transition: none; }
}
@media (forced-colors: active) {
  .track i, .mark, .phases i { forced-color-adjust: none; }
}
@media print {
  :root { color-scheme: light !important; }
  nav, .filters, .button, .themes, .actions { display: none; }
  .panel, tr { break-inside: avoid-page; }
}
`;

/** Runs before the page is drawn, so a chosen theme does not flash. */
export const THEME_SCRIPT = `
try {
  const theme = localStorage.getItem('qrypsol-theme');
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
} catch {}
`;

/** Makes the three theme buttons work. The website uses it too. */
export const THEME_SWITCH_SCRIPT = `
(() => {
  const root = document.documentElement;
  const choices = [...document.querySelectorAll('[data-choose]')];
  const showTheme = () => {
    for (const button of choices) button.setAttribute('aria-pressed', String(button.dataset.choose === (root.dataset.theme || 'system')));
  };
  showTheme();
  document.addEventListener('click', (event) => {
    const choice = event.target.closest('[data-choose]');
    if (!choice) return;
    const theme = choice.dataset.choose;
    if (theme === 'system') delete root.dataset.theme;
    else root.dataset.theme = theme;
    // Some browsers keep nothing for a file that was opened from the disk.
    try { localStorage.setItem('qrypsol-theme', theme); } catch {}
    showTheme();
  });
})();
`;

/** Runs in the browser. Only reads text that the page already contains, and makes no requests. */
export const SCRIPT = `${THEME_SWITCH_SCRIPT}
(() => {
  const source = document.getElementById('prompts');
  if (!source) return;
  const data = JSON.parse(source.textContent);
  const rows = [...document.querySelectorAll('#list tbody[data-severity]')];
  const chips = [...document.querySelectorAll('[data-filter]')];
  const search = document.getElementById('search');
  const category = document.getElementById('category');
  const shown = document.getElementById('shown');
  const empty = document.getElementById('empty');
  const status = document.getElementById('status');
  let severity = '';

  const apply = () => {
    const words = search.value.toLowerCase().split(/\\s+/).filter(Boolean);
    let visible = 0;
    for (const row of rows) {
      const match =
        (!severity || row.dataset.severity === severity) &&
        (!category.value || row.dataset.category === category.value) &&
        words.every((word) => row.dataset.text.includes(word));
      row.hidden = !match;
      if (match) visible++;
    }
    shown.textContent = visible === rows.length ? rows.length + (rows.length === 1 ? ' finding' : ' findings') : visible + ' of ' + rows.length + ' findings';
    empty.hidden = visible > 0;
    for (const chip of chips) chip.setAttribute('aria-pressed', String(chip.dataset.filter === severity));
  };

  const toggle = (row, open = !row.classList.contains('open')) => {
    row.classList.toggle('open', open);
    row.querySelector('.toggle').setAttribute('aria-expanded', String(open));
    row.querySelector('.detail').hidden = !open;
    const about = row.querySelector('.about');
    const text = document.getElementById('about-' + about.dataset.topic);
    if (text && !about.firstChild) about.append(text.content.cloneNode(true));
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
    const chip = event.target.closest('[data-filter]');
    if (chip) {
      severity = chip.dataset.filter;
      apply();
      return;
    }
    const show = event.target.closest('[data-show]');
    if (show) {
      search.value = show.dataset.show;
      severity = category.value = '';
      apply();
      const row = rows.find((candidate) => !candidate.hidden);
      if (row) {
        toggle(row, true);
        document.getElementById('findings').scrollIntoView();
        row.querySelector('.toggle').focus({ preventScroll: true });
      }
      return;
    }
    if (event.target.closest('#clear')) {
      search.value = severity = category.value = '';
      apply();
      search.focus();
      return;
    }
    const head = event.target.closest('#list tbody[data-severity] > tr:first-child');
    if (head && !String(getSelection())) toggle(head.parentElement);
  });
  search.addEventListener('input', apply);
  category.addEventListener('change', apply);
})();
`;
