
// Copy buttons. They copy the code that stands next to them.
document.addEventListener('click', async (event) => {
  const button = event.target.closest('.copy');
  if (!button) return;
  const code = button.closest('.cmd, .file').querySelector('code');
  const status = document.getElementById('status');
  try {
    await navigator.clipboard.writeText(code.textContent);
    button.textContent = 'Copied';
    status.textContent = 'Copied';
  } catch {
    getSelection().selectAllChildren(code);
    button.textContent = 'Selected';
    status.textContent = 'The text is selected. Copy it with your keyboard.';
  }
  setTimeout(() => {
    button.textContent = 'Copy';
    status.textContent = '';
  }, 1800);
});
