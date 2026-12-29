# Start and test every part of QrypSol

QrypSol comes in five forms: a command, an npm package, a website, a desktop app and a VS Code extension. This page starts each of them from the source code on your computer.

| I want to test | Go to |
| --- | --- |
| The command line tool | [1. Command line](#1-command-line) |
| The npm package | [2. npm package](#2-npm-package) |
| The website and the playground | [3. Website](#3-website-and-playground) |
| The desktop app on macOS, Windows or Linux | [4. Desktop app](#4-desktop-app) |
| The VS Code or Cursor extension | [5. VS Code extension](#5-vs-code-extension) |
| AI agents, the commit check, team messages | [6. Everything else](#6-everything-else) |
| All automatic tests | [7. Automatic tests](#7-automatic-tests) |

## Before you start

You need [Node.js](https://nodejs.org) 22.12 or later. Check it:

```bash
node --version
```

Do this once, in the main folder of the project. Every other part needs it:

```bash
npm install
npm run build
```

Run `npm run build` again whenever you change something in `src`.

All commands on this page start in the main folder of the project. After a `cd`, go back before you try the next part.

> [!TIP]
> `test-fixtures/vulnerable-app` is a small app that is broken on purpose. Use it to try things. Every password in it is fake.

## 1. Command line

```bash
node dist/cli.js scan ./test-fixtures/vulnerable-app --output ./reports --open
```

**You should see** two grades, both F, and the report in your browser. The files are in the `reports` folder. Delete it when you are done.

| Try this | You should see |
| --- | --- |
| `node dist/cli.js` | A welcome screen with the first steps |
| `node dist/cli.js explain pqc/md5` | What a problem means, in plain words |
| `node dist/cli.js scan ./test-fixtures/vulnerable-app --compliance all --pdf --output ./reports` | Tables for NIST, SOC 2, ISO 27001 and OWASP, and `qrypsol-audit-report.pdf` |
| `node dist/cli.js harden ./test-fixtures/vulnerable-app` | Problems in the Docker, Kubernetes and Terraform files |
| `node dist/cli.js deps ./test-fixtures/vulnerable-app` | Old and dangerous crypto packages |
| `node dist/cli.js scan-workspace . --output ./reports` | A ranking of the projects in this repository |
| `node dist/cli.js agent-audit ./test-fixtures/agent-app/vulnerable` | 21 problems in a small AI agent |
| `node dist/cli.js agent-audit ./test-fixtures/agent-app/safe` | The same agent, repaired: no problems |
| `node dist/cli.js scan ./test-fixtures/vulnerable-app --rules cnsa-2.0 --output ./reports` | More findings, because CNSA 2.0 is stricter |
| `node dist/cli.js certs ./test-fixtures/vulnerable-app` | The private key in the test app |
| `node dist/cli.js history . --max-commits 50` | Which secrets the last 50 commits of this repository added |
| `node dist/cli.js bench` | How fast signatures and key exchange are here. With Node.js 24.7 or later also ML-DSA and ML-KEM |

### Try the signed result

```bash
node dist/cli.js attest . --output ./reports
node dist/cli.js verify ./reports/qrypsol-attestation.json --key ./reports/qrypsol-attestation.pub.pem
```

**You should see** "Valid" and the grades of the newest commit. Now open `qrypsol-attestation.json`, change one number and run the second command again. It says "Not valid".

### Try the automatic fixes

Work on a copy, so that the test app stays broken:

```bash
cp -R test-fixtures/vulnerable-app my-test-app
node dist/cli.js fix my-test-app
node dist/cli.js fix my-test-app --apply
node dist/cli.js fix my-test-app --rollback
```

**You should see** first a preview that changes nothing, then "Applied 7 fixes", then "Restored 3 files". Delete `my-test-app` when you are done.

On Windows, make the copy in PowerShell with `Copy-Item -Recurse test-fixtures/vulnerable-app my-test-app`.

## 2. npm package

This tests what people get from npm, without publishing anything. First pack it into one file:

```bash
npm pack
```

Then install that file as a command on your computer:

```bash
npm install --global ./qrypsol-6.1.0.tgz
```

Now `qrypsol` works in every folder:

```bash
qrypsol --version
```

**You should see** `6.1.0`. Remove it again with:

```bash
npm uninstall --global qrypsol
```

> [!NOTE]
> `npx qrypsol` without the file downloads the package from npm. It does not use the code on your computer, and it only works once the package is published.

## 3. Website and playground

The website is ready in the `docs` folder. Open `docs/index.html` with a double click, or start a small web server:

| System | Command |
| --- | --- |
| macOS, Linux | `python3 -m http.server 8080 --directory docs` |
| Windows | `py -m http.server 8080 --directory docs` |

Then open <http://localhost:8080>. The playground is at <http://localhost:8080/playground.html>. Press `Ctrl+C` in the terminal to stop the server.

**Check** the light and dark buttons at the top right, the pages in the menu, and a scan in the playground.

The sources are in `site` and `playground`. After a change, build the pages again:

```bash
npm run site
npm run playground
```

## 4. Desktop app

### Start it from the source

This is the same on macOS, Windows and Linux:

```bash
cd apps/desktop
npm install
npm start
```

**You should see** the app with a short guide. Choose the example project to look around. To see your changes to the interface at once, use `npm run dev` instead of `npm start`.

### Build the installer

Each system builds its own installer. Run this in `apps/desktop`:

```bash
npm run dist
```

The result is in `apps/desktop/release`:

| System | File | How to open it |
| --- | --- | --- |
| macOS, Apple silicon | `QrypSol-<version>-mac-arm64.dmg` | Open it and drag QrypSol to Applications |
| macOS, Intel | `QrypSol-<version>-mac-x64.dmg` | The same |
| Windows | `QrypSol-<version>-win-x64.exe` | Double click it |
| Ubuntu, Debian | `QrypSol-<version>-linux-amd64.deb` | `sudo apt install ./QrypSol-<version>-linux-amd64.deb` |
| Other Linux | `QrypSol-<version>-linux-x86_64.AppImage` | `chmod +x QrypSol-*.AppImage`, then `./QrypSol-*.AppImage` |

`<version>` is the version of QrypSol. The app, the command line tool and the VS Code extension share one number.

The installers have no paid certificate, so your system warns you the first time:

- **macOS:** open the app once. Then choose **Open Anyway** in System Settings → Privacy & Security.
- **Windows:** choose **More info**, then **Run anyway**.

### You only have one computer?

GitHub can build for all three systems. Push the project, open **Actions** → **Release desktop app** → **Run workflow**. It builds and tests the app on Windows, macOS and Ubuntu, and publishes nothing. A tag such as `v6.1.0` also creates a release with all installers.

The same tag publishes to npm, the Visual Studio Marketplace and Open VSX. To check the packages without publishing, start **Publish to npm** or **Publish the VS Code extension** by hand.

## 5. VS Code extension

Build the extension into one file:

```bash
cd extensions/vscode-qrypsol
npm install
npm run package
```

Install it in VS Code:

```bash
code --install-extension vscode-qrypsol-6.1.0.vsix
```

If `code` is not found, or if you use Cursor or Windsurf: open the command palette (`Cmd+Shift+P` or `Ctrl+Shift+P`), choose **Extensions: Install from VSIX**, and pick the file.

Then create a file called `test.js` with this text, and save it:

```js
import { createHash } from 'node:crypto';
export const id = (text) => createHash('md5').update(text).digest('hex');
```

**You should see** a line under `createHash('md5')`, a light bulb with quick fixes, and both grades in the status bar at the bottom. Remove the extension in the Extensions view, or with:

```bash
code --uninstall-extension qrypsol.vscode-qrypsol
```

## 6. Everything else

### AI agents (MCP)

Run this in the main folder to connect Claude Code to your own build:

```bash
claude mcp add qrypsol-local -- node "$PWD/dist/cli.js" mcp
```

Then ask Claude: "Preview the QrypSol fixes for test-fixtures/vulnerable-app". Remove it with `claude mcp remove qrypsol-local`. The [README](README.md#qrypsol-mcp) has the settings for Claude Desktop and Cursor.

### The check before each commit

Try it in a new repository next to this one, not in this one:

```bash
mkdir ../guard-test
cd ../guard-test
git init
node ../QrypSol/dist/cli.js guard install
cp ../QrypSol/test-fixtures/vulnerable-app/server.ts .
git add server.ts
git commit -m "Try the check"
```

**You should see** "QrypSol stopped this commit", because the file contains fake keys. Delete the `guard-test` folder when you are done.

### Team messages

You can test this without Slack. Start a small receiver that prints what it gets:

```bash
node -e "require('http').createServer((q,s)=>{let b='';q.on('data',d=>b+=d).on('end',()=>{console.log(b);s.end('ok')})}).listen(9000)"
```

In a second terminal, send it a message:

```bash
node dist/cli.js scan ./test-fixtures/vulnerable-app --output ./reports --notify generic --webhook-url http://localhost:9000
```

**You should see** grades, counts and rule IDs in the first terminal, and no code or file names. For a real channel, create an incoming webhook in Slack, Discord or Teams and follow [Team notifications](README.md#team-notifications).

## 7. Automatic tests

| Part | Folder | Command |
| --- | --- | --- |
| Command line tool, website, README | main folder | `npm test` |
| Desktop app | `apps/desktop` | `npm test` |
| Desktop app, clicking through every page | `apps/desktop` | `npm run build`, then `npm run smoke` |
| VS Code extension | `extensions/vscode-qrypsol` | `npm test` |
| VS Code extension in a real editor | `extensions/vscode-qrypsol` | `npm run test:editor` |

Run `npm run build` in the main folder first, because some tests start the built command.

## When something does not work

| Problem | What to do |
| --- | --- |
| `Cannot find module .../dist/cli.js` | Run `npm run build` in the main folder |
| `command not found: qrypsol` | Use `node dist/cli.js`, or install it as in [part 2](#2-npm-package) |
| The desktop app or the extension does not build | Run `npm install` in the main folder too. Both use the engine from there |
| A test says that a page is not up to date | Run `npm run site` and `npm run playground` |
| Port 8080 is in use | Use another number, such as 8090, in the command and in the address |
