
// Filters the explanations while you type, and opens the one that a link points to.
(() => {
  const search = document.getElementById('search');
  const topics = [...document.querySelectorAll('.topic')];
  const groups = [...document.querySelectorAll('.group')];
  const shown = document.getElementById('shown');
  const none = document.getElementById('none');

  const apply = () => {
    const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
    let count = 0;
    for (const topic of topics) {
      topic.hidden = !words.every((word) => topic.dataset.text.includes(word));
      if (!topic.hidden) count++;
    }
    for (const group of groups) group.hidden = !group.querySelector('.topic:not([hidden])');
    none.hidden = count > 0;
    shown.textContent = words.length > 0 ? `${count} of ${topics.length} explanations` : '';
  };
  search.addEventListener('input', apply);

  const open = () => {
    const target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (!target) return;
    for (let box = target.closest('details'); box; box = box.parentElement.closest('details')) box.open = true;
    // A link to a rule opens its steps, but reading starts at the top of the explanation.
    (target.closest('.topic') ?? target).scrollIntoView();
  };
  addEventListener('hashchange', open);
  open();
  // The browser jumps to the rule itself once the page has loaded. This goes back up to the start of its explanation.
  addEventListener('load', () => requestAnimationFrame(open));
})();
