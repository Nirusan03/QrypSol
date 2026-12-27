# QrypSol for VS Code

Underlines leaked secrets, unsafe patterns, quantum-vulnerable cryptography and risky crypto dependencies while you work. The extension contains the same scanner as the [QrypSol command line tool](https://github.com/Nirusan03/QrypSol) and works without it. Your code stays on your machine: the extension makes no network requests and has no telemetry.

## What it does

- **Underlines findings** when you open or save a file. Critical and high findings are red, medium ones are yellow and low ones are blue. Hover over a line to read why it matters and what to move to.
- **Copy Agent Fix Prompt** in the light bulb menu copies a prompt for that finding, ready to paste into Claude, Cursor or another agent. Detected secrets are redacted.
- **Suppress line with `qrypsol-ignore`** in the same menu adds the right comment for the language. Where a comment cannot stand, such as in JSON, the menu says what to do instead.
- **Explanations in plain words.** Click the rule next to a message, such as `pqc/md5`, to read what it means, what can happen and how to fix it. This opens a page in your browser.
- **Grades in the status bar** rate the whole workspace for security hygiene and quantum readiness. Click them to scan again.

It follows the project's `.qrypsolrc.json` and `.qrypsolignore`. Findings recorded in a `.qrypsol-baseline.json` are not underlined, but the grades still count them.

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

## Build it yourself

The extension bundles the scanner from the root of this repository, so install both:

```bash
npm ci
```

```bash
cd extensions/vscode-qrypsol && npm ci && npm run package
```

This checks the types, builds `dist/extension.js` and writes `vscode-qrypsol-6.0.0.vsix`. Install the file with **Extensions: Install from VSIX** in VS Code, Cursor or Windsurf.

`npm test` runs the unit tests. `npm run test:editor` runs the extension in your installed VS Code with a temporary profile.

To publish it, change `publisher` in `package.json` to your own Marketplace publisher and run `npx vsce publish --no-dependencies`.
