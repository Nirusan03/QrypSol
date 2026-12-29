# QrypSol for VS Code

Finds leaked keys, unsafe code and cryptography that a quantum computer will break, while you or your AI agent write the code. Works in **VS Code, Cursor and Windsurf**.

**Your code stays on your machine.** The extension makes no network requests, has no telemetry and needs no account.

## What you see

- **Underlined problems** when you open or save a file. Critical and high findings are red, medium ones are yellow and low ones are blue. Hover over a line to read why it matters and what to use instead.
- **Two grades in the status bar**, from A+ to F: one for security today, one for readiness for quantum computers. Click them to scan again.

## Let your AI agent fix it

1. Click the light bulb on an underlined line.
2. Choose **Copy Agent Fix Prompt**.
3. Paste it into Claude Code, Cursor or another agent.

The prompt says what is wrong, where, why it matters and which steps fix it. Detected secrets are blacked out before you copy it.

## When a finding is fine as it is

Choose **Suppress line with `qrypsol-ignore`** in the same menu. It adds the right comment for the language. Where a comment cannot stand, such as in JSON, the menu says what to do instead.

New to security? Click the rule next to a message, such as `pqc/md5`, to read what it means in plain words. This opens a page in your browser.

## What it checks

| | |
| --- | --- |
| Secrets | API keys, tokens, passwords and private keys |
| Unsafe code | `eval`, commands built from input, open CORS, certificate checks that are switched off |
| Cryptography | RSA, elliptic curves, MD5, SHA-1, old TLS versions and more, in JavaScript, TypeScript, Python, Go, Java, Kotlin, Rust, PHP and Ruby |
| Packages | Crypto packages with known problems, from a list inside the extension |

Like every scanner of this kind, it can miss problems and report harmless code. In [15 popular open source projects](https://github.com/Nirusan03/QrypSol/blob/main/docs/BENCHMARKS.md), 7.3% of the findings were wrong, and those are fixed.

## Commands

| Command | What it does |
| --- | --- |
| QrypSol: Scan Workspace | Reads every file again and opens the Problems panel |
| QrypSol: Copy Agent Fix Prompt | Copies the prompt for the finding at the cursor |

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| `qrypsol.scanWorkspaceOnStartup` | `true` | Scans the whole workspace when it opens. The grades need this |
| `qrypsol.minimumSeverity` | `low` | Hides the underline of less severe findings |

The extension also follows the project's `.qrypsolrc.json` and `.qrypsolignore`. Findings recorded in a `.qrypsol-baseline.json` are not underlined, but the grades still count them.

## More from QrypSol

The [command line tool](https://github.com/Nirusan03/QrypSol) has the same scanner. It writes a dashboard and a fix plan for the whole project, checks pull requests and stops bad commits:

```bash
npx qrypsol scan . --open
```

Found a problem? [Open an issue](https://github.com/Nirusan03/QrypSol/issues/new/choose). To build the extension yourself, follow [TESTING.md](https://github.com/Nirusan03/QrypSol/blob/main/TESTING.md).
