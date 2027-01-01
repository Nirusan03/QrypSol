// What the command reference adds to the options, which it reads from the program itself.
// `title` and `when` are HTML. `examples` are pairs of a command and the sentence above it.
// `demo` is the name of an output in scripts/site.mjs, and the command that is shown above it.

export const COMMANDS = {
  scan: {
    title: 'Checks a whole project and writes the reports.',
    when: 'Start here. Run it once on your project, and again after you have fixed something.',
    examples: [
      ['npx qrypsol scan . --open', 'Check the current folder and open the report in the browser. The dot means "this folder".'],
      ['npx qrypsol scan . --output ./reports', 'Put the reports in a folder of their own.'],
      ['npx qrypsol scan ./project.zip --agent cursor', 'Check a .zip file without unpacking it, and write the fix plan for Cursor.'],
      ['npx qrypsol scan . --sarif --fail-on critical', 'Stop a build when something critical is found.'],
      ['npx qrypsol scan . --rules cnsa-2.0', 'Also use a pack of extra rules, or a file with your own.'],
    ],
    demo: ['scan', 'npx qrypsol scan . --fail-on critical'],
    notes: `<h3>The files it writes</h3>
<div class="scroll"><table class="options"><tbody>
<tr><th scope="row"><code>qrypsol-report.html</code></th><td>The report. Open it in a browser. It works offline. See <a href="report.html">Read the report</a>.</td></tr>
<tr><th scope="row"><code>CLAUDE_SECURITY_FIX.md</code></th><td>The fix plan for an AI coding agent. With <code>--agent cursor</code> it is <code>.cursorrules-security</code>, with <code>--agent generic</code> it is <code>QRYPSOL_FIX_PLAN.md</code>.</td></tr>
<tr><th scope="row"><code>qrypsol-cbom.json</code></th><td>The list of all cryptography in the project, for other tools.</td></tr>
<tr><th scope="row"><code>qrypsol.sarif</code></th><td>Only with <code>--sarif</code>. GitHub shows it in the Security tab.</td></tr>
</tbody></table></div>
<p class="note">These files list your weak spots. Add them to <code>.gitignore</code>, or write them somewhere else with <code>--output</code>.</p>`,
  },
  'scan-workspace': {
    title: 'Scans every project in one big folder, and ranks them.',
    when: 'Several projects live in one folder or repository, and you want to know which one needs help first.',
    examples: [
      ['npx qrypsol scan-workspace . --open', 'Scan every project below the current folder and open the ranking in the browser.'],
      ['npx qrypsol scan-workspace . --output ./reports --fail-on critical', 'Write the reports to a folder, and stop a build when any project has something critical.'],
    ],
    notes: '<p>It finds the folders in <code>packages</code>, <code>apps</code>, <code>services</code> and <code>libs</code>, the workspaces of npm, Yarn and pnpm, and Git repositories inside the folder. Each project gets its own grades. Run <code>scan</code> on a single project for its fix plan.</p>',
  },
  diff: {
    title: 'Checks only the lines that you added or changed.',
    when: 'Before you push, or in a pull request. Old problems in the rest of the code stay out of the way.',
    examples: [
      ['npx qrypsol diff', 'Compare with the main branch, or with the last commit when you are on it.'],
      ['npx qrypsol diff origin/main --fail-on high', 'Compare with a branch on the server, and fail on a new serious problem.'],
    ],
    demo: ['diff', 'qrypsol diff --fail-on high'],
    notes: '<p>It includes changes that you have not committed. In CI, fetch the whole history first. With <code>actions/checkout</code> that is <code>fetch-depth: 0</code>.</p>',
  },
  baseline: {
    title: 'Remembers the problems a project already has.',
    when: 'Your first scan shows hundreds of findings and you cannot fix them all today. Record them once, and let later scans report only new ones.',
    examples: [
      ['npx qrypsol baseline create', 'Record what is there now, in .qrypsol-baseline.json.'],
      ['npx qrypsol scan . --baseline .qrypsol-baseline.json --fail-on high', 'Fail only on problems that are new since then.'],
    ],
    demo: ['baseline', 'qrypsol baseline create'],
    notes: '<p>Commit the file, so that everyone in your team compares with the same state. It holds paths and fingerprints, never your code. When you have fixed something, create it again to make it smaller.</p>',
  },
  deps: {
    title: 'Checks the cryptography packages your project depends on.',
    when: 'You want to know if a package such as <code>jsonwebtoken</code> or <code>pycrypto</code> has a known hole, is abandoned, or only knows old cryptography.',
    examples: [
      ['npx qrypsol deps .', 'Check every manifest in the project.'],
      ['npx qrypsol deps package.json --fail-on high', 'Check one file, and fail on a serious problem.'],
    ],
    demo: ['deps', 'qrypsol deps .'],
    notes: '<p>It reads <code>package.json</code>, <code>package-lock.json</code>, <code>requirements.txt</code>, <code>pyproject.toml</code>, <code>go.mod</code> and <code>Cargo.toml</code>. The list of known holes is part of QrypSol, so it needs no network. It covers cryptography only, so keep using <code>npm audit</code> for everything else.</p>',
  },
  harden: {
    title: 'Checks Docker, Kubernetes and Terraform files, and prints the corrected lines.',
    when: 'Before you deploy. It finds containers that run as administrator, open ports, public storage and passwords in config files.',
    examples: [
      ['npx qrypsol harden .', 'Check every deployment file in the project.'],
      ['npx qrypsol harden deploy/k8s/api.yaml', 'Check one file.'],
    ],
    demo: ['harden', 'qrypsol harden .'],
    notes: '<p>It prints a checklist and writes no files. Values that are only known at deploy time, such as Helm templates, are not resolved.</p>',
  },
  'agent-audit': {
    title: 'Checks AI agents, their tools and MCP servers.',
    when: 'You build an agent or an MCP server, or your project has settings for one. An agent reads text from strangers, and this shows what such a text could make it do.',
    examples: [
      ['npx qrypsol agent-audit .', 'Check every agent file and settings file in the project.'],
      ['npx qrypsol agent-audit . --fail-on high', 'Stop a build on a serious problem.'],
    ],
    demo: ['agents', 'qrypsol agent-audit .'],
    notes: '<p>It reads JavaScript, TypeScript and Python that uses an agent package, and files such as <code>.mcp.json</code> and <code>.claude/settings.json</code>. It follows a value inside one file, and not from file to file.</p>',
  },
  certs: {
    title: 'Checks certificates and key files.',
    when: 'You have <code>.pem</code>, <code>.crt</code> or <code>.key</code> files, or SSH keys, and want to know which ones end soon, are too weak, or have to change before quantum computers arrive.',
    examples: [
      ['npx qrypsol certs ./deploy', 'Check every certificate and key in a folder.'],
      ['npx qrypsol certs ./deploy --cbom', 'Also write the list to qrypsol-certs-cbom.json, for other tools.'],
    ],
    demo: ['certs', 'qrypsol certs ./deploy'],
    notes: '<p>It works without a network, so it cannot tell whether a certificate was revoked. Private keys are never printed.</p>',
  },
  history: {
    title: 'Finds secrets in old Git commits.',
    when: 'You deleted a key from the code. It is still in the history, and in every copy of the repository. This shows which keys you have to replace.',
    examples: [
      ['npx qrypsol history', 'Read the newest 500 commits of this repository.'],
      ['npx qrypsol history . --max-commits 5000 --all-branches', 'Read more commits, on every branch.'],
      ['npx qrypsol history . --since "3 months ago"', 'Read only the last three months.'],
    ],
    demo: ['history', 'qrypsol history'],
    notes: '<p>"Deleted" means that the newest commit no longer has the key. It is still public if the repository is. Create a new key at the provider first, and turn off the old one. Changes that were made inside a merge commit are not read.</p>',
  },
  fix: {
    title: 'Repairs well-known problems, and shows you the changes first.',
    when: 'A scan found old hashes, old TLS versions or missing headers. These have a standard repair, so you do not have to type it yourself.',
    examples: [
      ['npx qrypsol fix .', 'Show what would change. No file is touched.'],
      ['npx qrypsol fix . --apply', 'Apply the safe fixes. The original files are saved first.'],
      ['npx qrypsol fix . --interactive', 'Decide about each fix with a key.'],
      ['npx qrypsol fix . --rollback', 'Undo the last run.'],
    ],
    demo: ['fix', 'qrypsol fix . --apply'],
    notes: '<p>Fixes are fixed rules, not AI. A <strong>safe</strong> fix has one right answer. The others, such as moving a key out of the code, wait until you add <code>--include-review</code>. "Safe" can still change results: SHA-256 gives other values than MD5, so stored hashes no longer match. Run your tests afterwards.</p><p>The saved originals are in <code>.qrypsol-backup</code> and can contain secrets. Git ignores the folder. Delete it when you are happy with the result.</p>',
  },
  attest: {
    title: 'Scans a commit and signs the result.',
    when: 'A client or an auditor asks what you checked. You give them a file that says it, and that nobody can change without being noticed. Think of a sealed letter.',
    examples: [
      ['npx qrypsol attest . --generate-key ../qrypsol-key.pem', 'The first time: make a key, keep it outside of the project, and sign with it.'],
      ['npx qrypsol attest . --key ../qrypsol-key.pem', 'After that: sign with the same key.'],
      ['npx qrypsol attest . --key ../qrypsol-key.pem --fail-on critical', 'Sign only when nothing critical is found.'],
    ],
    demo: ['attest', 'qrypsol attest . --key ../qrypsol-key.pem'],
    notes: '<p>The file holds the commit, the grades, counts and hashes. It holds no code, no file names and no secrets. Files are read from the commit, so changes that you have not committed do not count.</p><p class="note">Whoever has the private key can sign in your name. Keep it out of the repository. A signature proves who made a statement, and not that the project is safe.</p>',
  },
  verify: {
    title: 'Checks a signed result.',
    when: 'Somebody gave you a <code>qrypsol-attestation.json</code>. This shows whether it is unchanged since it was signed.',
    examples: [['npx qrypsol verify qrypsol-attestation.json --key qrypsol-attestation.pub.pem', 'Check the file with the public key of the signer.']],
    demo: ['verify', 'qrypsol verify qrypsol-attestation.json --key qrypsol-attestation.pub.pem'],
    notes: '<p>Exit code 0 means valid, and 1 means changed or signed by somebody else. It needs no network. Get the public key from a place you trust, and not from the same message as the file.</p>',
  },
  guard: {
    title: 'Checks every Git commit before it is saved.',
    when: 'You want to be sure that no key leaves your computer. Install it once per repository and forget about it.',
    examples: [
      ['npx qrypsol guard install', 'Add the check to this repository.'],
      ['npx qrypsol guard uninstall', 'Remove it again. Everything else in the hook stays.'],
      ["git commit --no-verify --message 'A commit without the check'", 'Skip the check once, when you are sure.'],
    ],
    demo: ['guard', "git commit --message 'Add payments'"],
    notes: '<p>It stops a commit that contains a critical secret, or quantum-vulnerable cryptography that was not there before. Old code that you only move does not block you. A hook runs on one computer and can be skipped, so also run <a href="automate.html#github">QrypSol in CI</a>.</p>',
  },
  probe: {
    title: 'Checks how a live website sets up its secure connections.',
    when: 'Your site is online and you want to see its TLS version, key exchange, certificate and security headers.',
    examples: [['npx qrypsol probe https://example.com', 'Check one server.']],
    demo: ['probe', 'qrypsol probe https://example.com'],
    notes: '<p>This is the one check that uses the network: it connects to the address you name, and nowhere else. Testing for post-quantum key exchange needs Node.js 24.7 or later. Older versions report it as unknown.</p>',
  },
  bench: {
    title: 'Measures how fast old and new cryptography is on your computer.',
    when: 'You plan the move to post-quantum cryptography and want to know what it costs in time and in bytes.',
    examples: [
      ['npx qrypsol bench', 'Compare signatures and key exchange. It takes about five seconds.'],
      ['npx qrypsol bench --json', 'Print the numbers for another program.'],
    ],
    demo: ['bench', 'qrypsol bench'],
    notes: '<p>ML-DSA and ML-KEM need Node.js 24.7 or later. On older versions you see their sizes, and a note. The numbers above are from one laptop, so yours will differ.</p>',
  },
  explain: {
    title: 'Says in plain words what a finding means.',
    when: 'A report shows a name you have never heard of. Type the rule from the report, or any word.',
    examples: [
      ['npx qrypsol explain pqc/md5', 'Explain one rule.'],
      ['npx qrypsol explain jwt', 'Search by word.'],
      ['npx qrypsol explain', 'List every explanation.'],
    ],
    demo: ['explain', 'qrypsol explain pqc/md5'],
    notes: '<p>The same texts are on <a href="explain.html">Explain a finding</a>, in the report and in the desktop app.</p>',
  },
  mcp: {
    title: 'Gives Claude, Cursor and other AI agents these checks as tools.',
    when: 'You work with an AI coding agent and want it to check its own work.',
    examples: [['claude mcp add qrypsol -- npx -y qrypsol mcp', 'Add it to Claude Code.']],
    notes: '<p>You do not run this command yourself. The agent starts it. <a href="automate.html#agents">Set it up for your agent</a>.</p>',
  },
};
