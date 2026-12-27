
// The terminal at the top, and the timeline.
(() => {
  const $ = (id) => document.getElementById(id);
  const calm = matchMedia('(prefers-reduced-motion: reduce)');

  // Types the command, then prints the saved output line by line.
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const output = Object.fromEntries(tabs.map((tab) => [tab.id, $(tab.getAttribute('aria-controls')).innerHTML.split('\n')]));
  let frame = 0;
  function play(tab) {
    cancelAnimationFrame(frame);
    const command = tab.dataset.command;
    const lines = output[tab.id];
    const view = $(tab.getAttribute('aria-controls'));
    const show = (letters, count) => {
      $('typed').textContent = command.slice(0, letters);
      view.innerHTML = lines.slice(0, count).join('\n');
    };
    view.scrollTop = 0;
    if (calm.matches) {
      show(command.length, lines.length);
      return;
    }
    const typing = 600;
    const printing = Math.min(1400, lines.length * 40);
    const start = performance.now();
    const step = (now) => {
      const time = now - start;
      const count = Math.max(0, Math.min(lines.length, Math.floor(((time - typing - 200) / printing) * lines.length)));
      show(Math.ceil((time / typing) * command.length), count);
      if (count < lines.length) frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
  }
  function select(tab, focus) {
    for (const other of tabs) {
      const active = other === tab;
      other.setAttribute('aria-selected', String(active));
      other.tabIndex = active ? 0 : -1;
      $(other.getAttribute('aria-controls')).hidden = !active;
    }
    if (focus) tab.focus();
    play(tab);
  }
  for (const [index, tab] of tabs.entries()) {
    tab.addEventListener('click', () => select(tab));
    tab.addEventListener('keydown', (event) => {
      const move = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[event.key];
      if (!move) return;
      event.preventDefault();
      select(tabs[(index + move + tabs.length) % tabs.length], true);
    });
  }
  if (!calm.matches) play(tabs[0]);

  // How long does this data have to stay secret?
  const year = $('year');
  const years = (count) => `${count} ${count === 1 ? 'year' : 'years'}`;
  function update() {
    const end = Number(year.value);
    $('chart').style.setProperty('--at', `${((end - 2026) / 15) * 100}%`);
    year.setAttribute('aria-valuetext', String(end));
    $('chosen').textContent = String(end);
    $('verdict').textContent =
      end > 2035
        ? `Data that must stay secret until ${end} outlives the cryptography around it by ${years(end - 2035)}. Whoever records it today can read it once a large quantum computer exists.`
        : end > 2030
          ? `Data that must stay secret until ${end} still needs protection after 2030, when RSA and elliptic curves are deprecated. Give new systems hybrid key exchange from the start.`
          : `Data that is harmless by the end of ${end} expires while RSA and elliptic curves are still allowed. The keys and certificates themselves still have to be replaced by the end of 2035.`;
  }
  year.addEventListener('input', update);
  update();
})();
