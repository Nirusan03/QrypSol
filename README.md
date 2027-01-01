# QrypSol

[![Tests](https://github.com/Nirusan03/QrypSol/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Nirusan03/QrypSol/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node.js 20+](https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js&logoColor=white)](https://nodejs.org)
[![CBOM: CycloneDX 1.6](https://img.shields.io/badge/CBOM-CycloneDX%201.6-6f42c1)](https://cyclonedx.org/capabilities/cbom/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0b7285)](#github-code-scanning)
[![Runs locally](https://img.shields.io/badge/your%20code-stays%20local-2ea44f)](#privacy)

**Check the code your AI writes, before you ship it.** One command finds leaked keys, unsafe code and cryptography that a quantum computer will break. Then it writes the fix plan for your AI agent.

```bash
npx qrypsol scan . --open
```

No account, no setup, no upload. It needs Node.js 20 or later.

```text
  1. Scan                      2. Look                       3. Fix
  +-----------------------+    +------------------------+    +--------------------------+
  | npx qrypsol scan .    |    | qrypsol-report.html    |    | CLAUDE_SECURITY_FIX.md   |
  |                       | -> |                        | -> |                          |
  | reads your code       |    | two grades from A+     |    | paste it into            |
  | on your machine       |    | to F, and what to      |    | Claude Code, Cursor      |
  |                       |    | fix first              |    | or Windsurf              |
  +-----------------------+    +------------------------+    +--------------------------+
```

**Made for** indie developers, startup engineers and small agencies who ship fast with AI agents and have no security team.

Tell your agent this, and review what it changes:

```text
Follow CLAUDE_SECURITY_FIX.md. Start with priority 1 and stop after each priority so I can review.
```

[Try it in your browser](https://nirusan03.github.io/QrypSol/playground.html) · [Ten-minute tutorial](https://nirusan03.github.io/QrypSol/start.html) · [Every finding explained](https://nirusan03.github.io/QrypSol/explain.html) · [Results on 15 real projects](docs/BENCHMARKS.md)

## What it can do

| Command | What it does |
| --- | --- |
| [`qrypsol scan`](#qrypsol-scan-target) | Checks code in nine languages, and writes the fix plan, a dashboard, a CBOM and SARIF |
| [`qrypsol scan-workspace`](#qrypsol-scan-workspace-path) | Scans every project of a monorepo on its own and ranks them |
| [`qrypsol diff`](#qrypsol-diff-base-ref) | Checks only the lines that changed since a branch or commit |
| [`qrypsol baseline`](#qrypsol-baseline-create-target) | Records the problems a project already has, so that scans report only new ones |
| [`qrypsol deps`](#qrypsol-deps-path) | Finds vulnerable, abandoned and quantum-vulnerable crypto packages, without a network |
| [`qrypsol harden`](#qrypsol-harden-path) | Checks Dockerfiles, Compose files, Kubernetes manifests and Terraform, and prints the fixes |
| [`qrypsol agent-audit`](#qrypsol-agent-audit-path) | Checks AI agents, their tools and MCP servers for injected commands, open access and shared keys |
| [`qrypsol certs`](#qrypsol-certs-path) | Checks certificates, key files and SSH keys for weak keys, end dates and quantum-vulnerable algorithms |
| [`qrypsol history`](#qrypsol-history-path) | Finds secrets in old Git commits, also the ones that were deleted later |
| [`qrypsol fix`](#qrypsol-fix-path) | Repairs old hashes, old TLS versions, missing headers and more, with a preview, a backup and an undo |
| [`qrypsol attest`](#qrypsol-attest-path) | Scans a commit and signs the result |
| [`qrypsol verify`](#qrypsol-verify-attestation) | Checks a signed result, without a network and without the project |
| [`qrypsol guard`](#qrypsol-guard) | Stops commits that contain critical secrets or new quantum-vulnerable cryptography |
| [`qrypsol probe`](#qrypsol-probe-https-url) | Checks the TLS setup of a live server |
| [`qrypsol bench`](#qrypsol-bench) | Measures how fast classical and post-quantum cryptography is on your computer |
| [`qrypsol explain`](#qrypsol-explain-topic) | Says in plain words what a finding means, why it matters and how to fix it |
| [`qrypsol mcp`](#qrypsol-mcp) | Gives Claude, Cursor, Windsurf and other AI agents these checks as tools |

You can also use it without the command line:

- [Desktop app](#desktop-app-windows-macos-ubuntu) for Windows, macOS and Ubuntu
- [VS Code extension](#vs-code-extension) that underlines problems while you work
- [GitHub Action](#github-code-scanning) for pull requests
- [Live playground](https://nirusan03.github.io/QrypSol/playground.html) to paste some code and try it in your browser

## How QrypSol compares

Semgrep, Gitleaks and Trivy are good, proven tools with far more users. QrypSol does not replace them. It covers a part that they leave open: **the cryptography in your own source code**.

| | QrypSol | [Semgrep](https://github.com/semgrep/semgrep) Community Edition | [Gitleaks](https://github.com/gitleaks/gitleaks) | [Trivy](https://github.com/aquasecurity/trivy) |
| --- | --- | --- | --- | --- |
| **Use it for** | A first check of a whole project, and the move to post-quantum cryptography | Bugs and unsafe patterns in code, and your own rules | Secrets, above all in old commits | Known vulnerabilities in packages, containers and clusters |
| Quantum-vulnerable cryptography in source code | **Yes, in 9 languages, without rules to write** | Only with rules from others or your own | No | No. Finds certificates and keys in container images (experimental) |
| List of all cryptography (CBOM) | **Yes, CycloneDX 1.6 from source code** | No | No | From container images (experimental) |
| AI agents and MCP servers | **Yes, in JavaScript, TypeScript, Python and settings files** | With rules | No | No |
| Your own rules | Yes, one line at a time | **Best choice. Follows values through a function** | Yes, for secrets | Yes, for settings |
| Unsafe code | A few common patterns | **Best choice. Over 30 languages** | No | No |
| Secrets in current files | Yes | Not the focus. Semgrep Secrets is a separate product | **Yes, with far more key formats** | Yes |
| Secrets in the Git history | Yes, with fewer key formats | No | **Best choice** | No |
| Vulnerable packages | Crypto packages only, offline | Semgrep Supply Chain is a separate product | No | **Best choice. Most ecosystems** |
| Docker, Kubernetes, Terraform | 11 checks, with the fix | With rules | No | **Best choice** |
| Fix plan for an AI agent | **One file for the whole project, written on your machine** | Gives findings to the agent while it writes | No | Answers the agent's questions |
| MCP server | Yes | Yes | No | Yes, as a plugin |
| Reads code on your machine | Yes | Yes | Yes | Yes |
| Experience | New, one maintainer | Since 2019, a company | Since 2018. Gets security patches only, [Betterleaks](https://github.com/betterleaks/betterleaks) follows | Since 2019, a company |

**Which one should you take?**

- **You ship with an AI agent and have checked nothing so far:** start with QrypSol. One command gives you a grade and a plan.
- **You may have committed a key in the past:** run `qrypsol history` for the common keys, and Gitleaks or Betterleaks once over the whole history for all the others.
- **You ship containers or have many dependencies:** add Trivy.
- **You want deep checks of your code, or rules that follow a value through it:** add Semgrep.
- **A client asks about post-quantum or a CBOM:** that is what QrypSol is for.

*Checked against the documentation of each project on 30 December 2026. Something wrong or out of date? [Open an issue](https://github.com/Nirusan03/QrypSol/issues/new/choose).*

## Run it from source

```bash
git clone https://github.com/Nirusan03/QrypSol.git
cd QrypSol
npm install
npm run build
node dist/cli.js scan ./test-fixtures/vulnerable-app --open
```

To start the website, the desktop app, the VS Code extension or the npm package from source, follow [TESTING.md](TESTING.md). In the terminal, type `qrypsol` without anything else for a short guide.

## How it fits together

One engine does all the checking. Everything else is a way to reach it.

```text
  Your terminal    AI agents     Pull requests    VS Code       Desktop app    Browser
  qrypsol          Claude,       GitHub Action    extension     Windows,       playground
                   Cursor                                       macOS, Linux
       |               |               |              |              |             |
       |          qrypsol mcp     qrypsol scan        |              |             |
       |          (JSON-RPC)          (CLI)           |              |             |
       v               v               v              v              v             v
  +-----------------------------------------------------------------------------------+
  |  Engine (src/engine)                                    runs on your machine      |
  |                                                                                   |
  |  walker        reads folders and .zip files, follows .qrypsolignore               |
  |  rules         secrets and unsafe code                                            |
  |  ast + langs   cryptography in nine languages and in config files                 |
  |  deps          crypto packages, with an offline list of known vulnerabilities     |
  |  iac           Dockerfiles, Compose, Kubernetes, Terraform                        |
  |  agent         AI agents, their tools, MCP servers and settings                   |
  |  policy        your own rules, from a YAML file                                   |
  |  baseline      what was known before          suppress   what you accepted        |
  |  scorer        security hygiene and quantum readiness, from A+ to F               |
  |  compliance    controls of NIST, SOC 2, ISO 27001 and OWASP for every rule        |
  +-----------------------------------------------------------------------------------+
       |               |               |              |              |
       v               v               v              v              v
   Fix plan        Dashboard         CBOM           SARIF         Terminal
   (Markdown)      (HTML, PDF)   (CycloneDX 1.6)   (2.1.0)

  Separate from this: probe connects to the server you name, and guard runs before a commit.
```

Secrets are masked inside the engine, before a finding exists. No output can contain one that QrypSol recognised.

## What you get

| Output | File | Use it to |
| --- | --- | --- |
| Terminal summary | none | See both grades and the worst findings at a glance |
| Fix plan | `CLAUDE_SECURITY_FIX.md`, `.cursorrules-security` or `QRYPSOL_FIX_PLAN.md` | Hand the work to an AI coding agent |
| Dashboard | `qrypsol-report.html` | Search, filter and copy a fix prompt for each finding. One file that works offline |
| CBOM | `qrypsol-cbom.json` | Keep an inventory of every algorithm you use, in CycloneDX 1.6 format |
| SARIF | `qrypsol.sarif`, with `--sarif` | Show the findings in the Security tab of GitHub and in pull requests |
| Signed result | `qrypsol-attestation.json`, with `attest` | Show others what was found for a commit. They can check that nobody has changed it |
| Audit report | `qrypsol-audit-report.pdf`, with `--pdf` | Give managers, clients and auditors a document they can read. See [the audit report](#the-audit-report) |
| Workspace dashboard | `qrypsol-workspace.html` and `qrypsol-workspace-cbom.json`, with `scan-workspace` | Compare all projects of a monorepo |

This is the output for the vulnerable app in [`test-fixtures`](test-fixtures/vulnerable-app), shortened:

```text
Scanned vulnerable-app (23 files, 0.06s)

Grades  A is best, F is worst
  Security hygiene   F    0  ●─────────────────────────────────────────────────
  Quantum readiness  F    0  ●─────────────────────────────────────────────────
                             F                             D    C    B    A

Findings  119 in total
  ■ Critical    16  ██████████
  ▲ High        63  ████████████████████████████████████████
  ◆ Medium      34  ██████████████████████
  ○ Low          6  ████

Fix first  one line for each kind of problem
  ■ Critical  Anthropic API key in source  secret/anthropic-key
              .env.example:4
  ■ Critical  AWS secret access key in source  secret/aws-secret-key
              .env.example:3
  ■ Critical  GitHub token in source  secret/github-token
              auth.py:15
  ...
              40 more kinds of problem in the reports

Cryptography
  Algorithms       16 quantum-vulnerable, 10 weak today, 7 quantum-safe
  Crypto packages  9 to replace, 4 to review, 1 post-quantum ready
```

## Commands

### `qrypsol scan <target>`

The target is a folder or a `.zip` file. Archives are read in memory and never unpacked to disk.

| Option | What it does |
| --- | --- |
| `-a, --agent <name>` | Who the fix plan is written for: `claude` (default), `cursor` or `generic` |
| `-o, --output <dir>` | Where to write the reports. The default is the current folder |
| `--sarif` | Also writes `qrypsol.sarif`. `--format sarif` does the same |
| `--fail-on <severity>` | Ends with exit code 1 if a finding is this severe or worse: `critical`, `high`, `medium` or `low` |
| `--baseline <file>` | Leaves out the findings in this file, so only new ones are reported and can fail the gate. See [`baseline`](#qrypsol-baseline-create-target) |
| `--compliance <framework>` | Rates the project against `nist`, `soc2`, `iso27001`, `owasp` or `all`. See [Compliance](#compliance) |
| `--rules <file>` | Also runs the rules in this YAML file, or a built-in pack. See [your own rules](#your-own-rules) |
| `--pdf` | Also writes `qrypsol-audit-report.pdf`. See [the audit report](#the-audit-report) |
| `--notify <service>` | Sends a summary to `slack`, `discord`, `teams` or `generic`. See [Team notifications](#team-notifications) |
| `--webhook-url <url>` | The address of the channel. The variable `QRYPSOL_WEBHOOK_URL` is the safer place for it |
| `--notify-format <service>` | The format of the message, when QrypSol cannot tell it from the address |
| `--notify-on <when>` | `always` (default), or `fail` to send only when the gate fails |
| `--open` | Opens the dashboard when the scan finishes |
| `--ai-fix` | Adds suggested patches from your own AI provider. See [AI patches](#ai-patches-optional) |

```bash
qrypsol scan ./project.zip --agent cursor --output ./reports
```

Without `--fail-on`, the exit code is 0 when the scan completes, even if it finds problems. It is 1 when the scan cannot run. The reports are always written before the gate decides, so a failed job still has them.

> [!NOTE]
> The reports list your weak spots. Add them to `.gitignore`, or write them somewhere else with `--output`.

### `qrypsol scan-workspace <path>`

Scans each project of a monorepo, or of a folder with several repositories, and gives each one its own grades.

```bash
qrypsol scan-workspace . --output ./reports --fail-on critical
```

```text
Leaderboard
┌───┬─────────────────────┬──────────┬──────────┬──────────┬──────┬────────┬─────┐
│ # │ Project             │ Security │ Quantum  │ Critical │ High │ Medium │ Low │
│ 1 │ packages/ui         │ A+ (100) │ A+ (100) │        0 │    0 │      0 │   0 │
│ 2 │ apps/web            │ A+ (100) │ C (76)   │        0 │    2 │      0 │   0 │
│ 3 │ services/legacy-api │ F (0)    │ F (0)    │       16 │   63 │     34 │   6 │
└───┴─────────────────────┴──────────┴──────────┴──────────┴──────┴────────┴─────┘
```

It finds projects in three ways:

- each folder inside `packages`, `apps`, `services` and `libs`
- the workspaces listed in `package.json` (npm and Yarn) or `pnpm-workspace.yaml`
- nested Git repositories and submodules

Files outside every project get a row of their own, so nothing is missed. The settings of the workspace apply to every project, and a project can add its own. A project can also set its own `failOn`.

| Option | What it does |
| --- | --- |
| `-o, --output <dir>` | Where to write `qrypsol-workspace.html` and `qrypsol-workspace-cbom.json`. The default is the current folder |
| `--fail-on <severity>` | Ends with exit code 1 if any project has a finding this severe or worse |
| `--open` | Opens the dashboard when the scan finishes |

The CBOM lists each algorithm once for the whole workspace, and says which projects use it.

### `qrypsol diff [base-ref]`

Checks only the lines that you added or changed. Old problems in the rest of the code stay out of the way.

```bash
qrypsol diff                      # everything since the main branch, or since the last commit when you are on it
qrypsol diff origin/main --fail-on high
```

```text
Compared with HEAD 1f0c9a47d2 (1 changed file, 0.09s)

■ Critical  Stripe live key in source  secret/stripe-live-key
            pay.js:3
            const stripe = new Stripe('sk_live_[REDACTED]');

◆ Medium    Classical digital signature (RSA or ECDSA) (RSA)  pqc/classical-signature
            pay.js:2
            export const sign = crypto.createSign('RSA-SHA256');
            Move to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-lived roots.

2 new findings: 1 critical, 1 medium.
To learn what a finding means: qrypsol explain secret/stripe-live-key

✗ Gate failed: 1 finding is high or worse. Exiting with code 1.
```

It compares with the point where your branch started, and includes changes that you have not committed and new files. A problem that a change causes on another line counts as new too, for example when you edit a constant that a call further down uses. Code that you only move does not.

| Option | What it does |
| --- | --- |
| `--fail-on <severity>` | Ends with exit code 1 if a new finding is this severe or worse |
| `-o, --output <dir>` | Also writes the reports, for the new findings only |
| `--sarif` | Also writes the reports, with `qrypsol.sarif` |
| `-a, --agent <name>` | Who the fix plan is written for |

In CI, fetch the whole history first. With `actions/checkout`, that is `fetch-depth: 0`.

### `qrypsol baseline create [target]`

A project with hundreds of old findings cannot fix them all on the first day. Record them once, and let the gate watch for new ones:

```bash
qrypsol baseline create                                               # writes .qrypsol-baseline.json
qrypsol scan . --baseline .qrypsol-baseline.json --fail-on high       # fails on new findings only
```

Commit the file, so that everyone compares with the same state. It holds the rule, the path and a hash of the code for each finding, and never the code itself. Findings keep their match when lines above them move or when the indentation changes. A second copy of a known problem in the same file is new.

The scores and the CBOM still count known findings, because they are still there. When you have fixed some, create the baseline again to make it smaller.

> [!NOTE]
> A password that someone could guess leaves no hash in the file, because the hash would help to guess it. If such a password is replaced by another one on the same line, `--baseline` treats it as known. `qrypsol diff` reports it. API keys with a known format are recognised as new in both.

### `qrypsol deps <path>`

Reads `package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `go.mod` and `Cargo.toml`, and names a replacement for each problem. The path is a folder, a `.zip` file or one of these files.

```bash
qrypsol deps . --fail-on high
```

```text
■ Critical  pycrypto 2.6.1  Crypto dependency that is no longer maintained
            requirements.txt:2  deps/unmaintained
            Its last release is from 2014, and its known vulnerabilities will not be fixed. New
            problems in pycrypto stay open, and it will never support post-quantum algorithms. Known
            problems: CVE-2013-7459 (critical): Buffer Overflow in pycrypto. CVE-2018-6594 (high):
            Pycrypto generates weak key parameters.
            Move to cryptography 48 or later, which supports ML-DSA and ML-KEM. pycryptodome keeps
            the same Crypto module names, which makes it the quickest first step
```

| Rule | What it finds |
| --- | --- |
| `deps/vulnerable-version` | A version with a known vulnerability, such as `jsonwebtoken` 8 or an old `openssl` crate |
| `deps/unmaintained` | Packages that get no more fixes, such as `crypto-js` and `pycrypto` |
| `deps/broken-algorithm` | Packages that exist for a broken algorithm, such as `md5` and `sha1` |
| `deps/quantum-vulnerable` | Packages that offer only RSA or elliptic curves, such as `node-rsa` and `ecdsa` |
| `deps/insecure-source` | Packages that are fetched without encryption |
| `deps/unpinned` | Crypto packages without a version, so that the next install can bring any code |

`scan` includes these checks. Its findings also go into the dashboard, and the packages go into the CBOM.

It covers cryptography only, so keep the audit tool that you use for everything else. The list of vulnerabilities is part of QrypSol and carries its date, so new entries arrive with new versions of QrypSol.

### `qrypsol harden <path>`

Checks deployment files for settings that hand an attacker the machine or the data. The path is a folder, a `.zip` file or a single file.

```bash
qrypsol harden . --fail-on high
```

| Check | Where |
| --- | --- |
| Containers that run as root | All |
| `privileged: true`, and powerful capabilities such as `SYS_ADMIN` | Compose, Kubernetes, Terraform |
| The Docker or containerd socket mounted into a container | Compose, Kubernetes, Terraform |
| `hostNetwork`, `hostPID` and `hostIPC`, or the same settings in Compose | Compose, Kubernetes, Terraform |
| Ports open to `0.0.0.0/0` or `::/0` | Compose, Kubernetes, Terraform |
| Passwords and tokens in `ENV`, `ARG`, `environment`, `env`, Secret manifests and resource arguments | All |
| Storage and databases without encryption | Kubernetes storage classes, Terraform |
| Public buckets, and databases with a public address | Terraform |

Each problem comes with a fix for your file:

```text
■ Critical  Container can control the container runtime  iac/docker-socket
            deploy/k8s/api.yaml:32  /var/run/docker.sock
            docker-compose.yml:30   /var/run/docker.sock in agent

            The runtime socket accepts commands from anyone who can open it. A process with access
            can start a privileged container and take over the host. Mounting it read-only does not
            help.

            Fix for deploy/k8s/api.yaml:32
              # Remove the volume "docker" and its volumeMounts entry.
              # To read metadata about pods, use the Kubernetes API with a service account instead.

            Fix for docker-compose.yml:30
              services:
                socket-proxy:
                  image: tecnativa/docker-socket-proxy
                  environment: { CONTAINERS: 1 } # read access to this part of the API only
                  volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]
                agent:
                  environment: { DOCKER_HOST: "tcp://socket-proxy:2375" }
```

It reads the files as they are. Helm templates, Terraform modules from a registry and values that are only known at deploy time are not resolved. `harden` prints a checklist and writes no report files.

### `qrypsol agent-audit <path>`

An AI agent reads web pages, issues and documents, and a sentence hidden in one of them can tell it what to do. This command checks what could happen then. It reads JavaScript, TypeScript and Python that uses an agent or MCP package, and settings files such as `.mcp.json`, `.cursor/mcp.json` and `.claude/settings.json`.

```bash
qrypsol agent-audit .
qrypsol agent-audit . --fail-on high   # for CI
```

| Rule | What it finds |
| --- | --- |
| `agent/tool-shell` | A tool that puts its input into a shell command |
| `agent/tool-sql` | A tool that puts its input into a database query |
| `agent/tool-file-write` | A tool that writes or deletes files at any path |
| `agent/model-output-exec` | An answer of a model that is run as code |
| `agent/prompt-injection` | Text from outside that becomes part of the system prompt |
| `agent/shared-credential` | A key in an agent file, or the key of an administrator |
| `agent/insecure-transport` | An MCP server that is open to the network without a login, or reached without TLS |
| `agent/broad-access` | A setting that gives an agent the whole disk, every command, or every tool without a question |

It follows a value inside one file, and knows common checks: a schema with fixed values, a list of allowed values, an argument list instead of a shell, a placeholder in a query. A value that travels through several files is not followed. [`test-fixtures/agent-app`](test-fixtures/agent-app) has the same small agent twice, once broken and once repaired.

### `qrypsol certs <path>`

Reads `.pem`, `.crt`, `.cer`, `.der`, `.pub` and `.key` files, and SSH keys. It lists every certificate and key, and reports:

- RSA and elliptic curves, with the dates of NIST: deprecated after 2030, disallowed after 2035. A certificate that ends earlier is a small problem, and one that lives longer is a big one
- RSA keys with less than 2048 bits, and other keys that are too short
- Signatures with MD5 or SHA-1
- Certificates that have expired, or will within 30 days

```bash
qrypsol certs ./deploy
qrypsol certs ./deploy --cbom   # also writes qrypsol-certs-cbom.json
```

It does not ask a server whether a certificate was revoked, and does not check who signed it. Private keys are read to learn their algorithm, and never printed.

### `qrypsol history [path]`

A key that you delete is still in the Git history, and in every copy of the repository. This command reads old commits and says for each secret who added it, when, and whether the newest commit still has it.

```bash
qrypsol history
qrypsol history . --max-commits 5000 --all-branches
qrypsol history . --since "3 months ago" --fail-on high
```

| Option | What it does |
| --- | --- |
| `--max-commits <n>` | How many commits to read, the newest first. The default is 500, and the output says when there are more |
| `--since <date>` | Only commits after this date |
| `--all-branches` | Every branch and tag, and not only the current branch |

Replace every key that it finds, also the deleted ones. Removing a file from the history comes second, because somebody may have a copy. Changes that were made inside a merge commit are not read.

### `qrypsol fix [path]`

Repairs well-known problems for you. Every fix is a fixed rule, so the same code always gets the same change. No AI is involved, and nothing leaves your machine. Without `--apply` it only shows a diff and changes no file.

```bash
qrypsol fix .                           # show the changes
qrypsol fix . --apply                   # apply the safe fixes
qrypsol fix . --apply --include-review  # apply the ones that need your review as well
qrypsol fix . --interactive             # ask about each one
qrypsol fix . --rollback                # undo the last run
```

| Option | Default | What it does |
| --- | --- | --- |
| `--dry-run` | on | Only shows the changes |
| `--apply` | off | Applies the safe fixes, after a backup |
| `--include-review` | off | With `--apply`: also applies the fixes that need your review |
| `--interactive` | off | Asks about each fix: `y` applies it, `n` skips it, `a` applies it and all others of its kind, `q` stops asking and applies what you accepted |
| `--rollback` | off | Restores the files from the latest backup |
| `--force` | off | With `--rollback`: also restores files that you changed after the fix |

#### Safety tiers

A *safe* fix has one right answer. A *review* fix is right in most projects, but only you know whether it is right in yours.

| Fix | Where | Tier |
| --- | --- | --- |
| MD5 and SHA-1 to SHA-256 | JavaScript, TypeScript, Python | Safe |
| The same, in code about passwords, in files that implement a standard such as WebSocket or Content-MD5, or with `usedforsecurity=False` | JavaScript, TypeScript, Python | Review |
| Old TLS versions to TLS 1.3 | JavaScript, TypeScript, Python, Nginx | Safe |
| TLS 1.2 and 1.3 to only TLS 1.3, and connections from Nginx to your own servers | Nginx | Review |
| Missing `Strict-Transport-Security`, `X-Content-Type-Options` and `X-Frame-Options` | Nginx | Safe. Review when the server includes other files |
| `origin: '*'` to `process.env.ALLOWED_ORIGIN` | JavaScript, TypeScript | Review |
| A user other than root | Dockerfile | Review |
| Secrets in code to `process.env.NAME` or `os.environ["NAME"]` | JavaScript, TypeScript, Python | Review |

"Safe" means that the code stays correct. It can still change what your program does: SHA-256 gives other values than MD5, so stored hashes no longer match, and software from before about 2019 cannot connect with TLS 1.3. The notes under the diff say what to check, so run your tests afterwards.

For a secret, only the name of the variable goes into `.env.example`, never the value. The old secret is still in your Git history, so create a new one at the provider and turn the old one off.

#### What protects your files

- **Backup first.** The original files are saved in `.qrypsol-backup/<time>/` before the first change. If one file cannot be written, all of them are put back.
- **Syntax check.** Each patched file is read again in memory. If a patch would break a script, that file is left alone and you see why.
- **Your exceptions count.** `.qrypsolignore`, `.qrypsolrc.json` and `qrypsol-ignore` comments apply here too. A line with such a comment is never touched.
- **Only the fix changes.** Formatting, comments, line endings and file permissions stay as they are.

#### Before and after

After `--apply`, QrypSol scans the project again and shows the difference:

```text
✓ Applied 4 fixes in 3 files
  cache.ts:3    MD5 to SHA-256
  nginx.conf:1  Added Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options
  nginx.conf:3  Old TLS versions to TLS 1.3
  server.ts:7   Old TLS versions to TLS 1.3

Before and after
  Security hygiene: A- (92) -> A- (92)
  Quantum readiness: F (53) -> A+ (100)
  Findings: 6 -> 1
  Critical and high: 4 -> 0
```

Most findings need a decision that no rule can make, such as which algorithm replaces an RSA key. Those stay in the [fix plan](#using-the-fix-plan).

#### Undo

`qrypsol fix . --rollback` restores the exact bytes from the latest backup and then deletes that backup. Run it again to go back one step further. If you edited a file after the fix, it stops and names the file, so that your work is not lost. `--force` restores it anyway.

> [!IMPORTANT]
> Backups hold your original files, with any secrets in them. Only your user can read the folder, and Git ignores it. Delete `.qrypsol-backup` when you are happy with the result.

### `qrypsol attest <path>`

Scans a commit and signs the result. A client, an auditor or a deployment can then check what was found, and that nobody has changed it since. Think of a sealed letter: everybody can read it, and everybody sees if the seal is broken.

```bash
qrypsol attest . --generate-key ~/keys/qrypsol.pem   # the first time
qrypsol attest . --key ~/keys/qrypsol.pem            # after that
```

It writes three files: `qrypsol-attestation.json`, the public key and the CBOM. The attestation holds the commit, both grades, the number of findings, the number of rules, the hash of the CBOM and the time. It holds no code, no file names and no secrets.

| Option | What it does |
| --- | --- |
| `--key <file>` | Signs with this private key, Ed25519 or ML-DSA in PEM format. A password goes into the variable `QRYPSOL_KEY_PASSPHRASE` |
| `--generate-key <file>` | Makes a new key and keeps it in this file. It never replaces a file |
| `--algorithm <name>` | `ed25519` (default), or `ml-dsa-65`, which is safe against quantum computers and needs Node.js 24.7 |
| `--commit <ref>` | Another commit, branch or tag than the newest commit |
| `--rules <file>` | Also runs [your own rules](#your-own-rules). Their hash becomes part of the result |
| `--fail-on <severity>` | Signs nothing when a finding is this severe or worse |

Without a key, it makes one, uses it once and throws it away. That is good for trying it out. The files are read from Git and not from the folder, so changes that you have not committed cannot slip in.

The content is an [in-toto](https://in-toto.io) statement and is signed in the way of [DSSE](https://github.com/secure-systems-lab/dsse), like other proofs in a software supply chain.

> [!IMPORTANT]
> A signature proves who made a statement, and not that the project is safe. Keep the private key out of the repository.

### `qrypsol verify <attestation>`

```bash
qrypsol verify qrypsol-attestation.json --key qrypsol-attestation.pub.pem
qrypsol verify qrypsol-attestation.json --key qrypsol-attestation.pub.pem --cbom qrypsol-cbom.json
```

Ends with exit code 0 when the signature fits, and with 1 when a single character was changed. It needs no network and no project. Get the public key from a place you trust, such as the website of the signer. Somebody who changes the file could put another key next to it.

### `qrypsol guard`

```bash
qrypsol guard install     # adds the check to the pre-commit hook of this repository
qrypsol guard uninstall   # removes it, and keeps everything else in the hook
qrypsol guard run         # checks the staged files now
```

The hook reads only what you staged. It stops the commit for:

- any critical secret in a staged file
- quantum-vulnerable or broken cryptography that the last commit did not have. Old code that you only move or edit around does not block you

```text
✗ QrypSol stopped this commit. 2 problems in the staged files:

■ Critical  Stripe live key in source  secret/stripe-live-key
            pay.js:3
            const stripe = new Stripe('sk_live_[REDACTED]');

◆ Medium    Classical digital signature (RSA or ECDSA) (RSA)  pqc/classical-signature
            pay.js:2
            export const sign = crypto.createSign('RSA-SHA256');
            Move to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-lived roots.

Move secrets to environment variables, then stage the file again. A real key that was ever pushed
has to be replaced too.
What does it mean? qrypsol explain secret/stripe-live-key
False alarm? Add a comment with qrypsol-ignore secret/stripe-live-key on the line above.
To commit anyway: git commit --no-verify
```

If a commit is intentional, skip the check once with `git commit --no-verify`. An existing hook stays in place, and the check is added to it. If the repository uses Husky, `install` shows the line to add to `.husky/pre-commit` instead.

A hook runs on one machine and can be skipped, so also run QrypSol in CI.

### `qrypsol probe <https-url>`

Connects to a live server and checks the TLS version, key exchange, cipher suite, certificate key and four security headers: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options` and `X-Frame-Options`.

```bash
qrypsol probe https://example.com
```

Testing for post-quantum key exchange needs a client that can offer it. That means OpenSSL 3.5 or later, which comes with recent Node.js 24 releases. On older versions the probe reports the key exchange as `UNKNOWN` and does not blame the server.

### `qrypsol bench`

Measures how long keys, signatures and key exchange take on your computer, with the cryptography that is part of Node.js: RSA-2048, ECDSA P-256, Ed25519 and X25519, next to ML-DSA-65 and ML-KEM-768. It also shows how large keys and signatures get, because that is what breaks a column with a fixed length.

```bash
qrypsol bench
qrypsol bench --json --duration 1000   # a second for each operation, for more exact numbers
```

ML-DSA and ML-KEM need Node.js 24.7 or later. On an older version you see their sizes from the standards, and a note.

### `qrypsol explain [topic]`

New to security? This command explains every finding in plain words: what it is, an example from daily life, what can happen, how soon to fix it, the steps, and the code before and after.

```bash
qrypsol explain pqc/md5   # a rule from a report
qrypsol explain jwt       # any word
qrypsol explain           # the list of all explanations
```

The same texts are next to each finding in the report, in the desktop app and in the playground, and [on the website](https://nirusan03.github.io/QrypSol/explain.html).

### `qrypsol mcp`

Runs QrypSol as a local [Model Context Protocol](https://modelcontextprotocol.io) server on standard input and output. Your AI agent can then check its own work.

| Tool | What it does |
| --- | --- |
| `qrypsol_scan_path` | Scans a folder, `.zip` file or single file, and returns grades and findings as JSON |
| `qrypsol_generate_cbom` | Returns the CycloneDX 1.6 CBOM for a path |
| `qrypsol_harden_iac` | Checks Docker, Kubernetes and Terraform files, and returns the corrected settings |
| `qrypsol_agent_audit` | Checks AI agents, their tools and MCP servers |
| `qrypsol_audit_certs` | Lists certificates and keys, and what is wrong with them |
| `qrypsol_scan_history` | Finds secrets in old Git commits |
| `qrypsol_preview_fixes` | Shows what `qrypsol fix` would change, as diffs. Changes nothing |
| `qrypsol_apply_fixes` | Applies the safe fixes, and with `includeReview` all of them, after a backup |
| `qrypsol_probe_tls` | Checks the TLS setup, post-quantum key exchange and security headers of a live server |

**Claude Desktop:** open Settings → Developer → Edit Config, add this to `claude_desktop_config.json`, and restart Claude. The file is in `~/Library/Application Support/Claude/` on macOS and in `%APPDATA%\Claude\` on Windows.

```json
{
  "mcpServers": {
    "qrypsol": {
      "command": "npx",
      "args": ["-y", "qrypsol", "mcp"]
    }
  }
}
```

**Cursor:** save this as `.cursor/mcp.json` in your project, or as `~/.cursor/mcp.json` for all projects. Windsurf reads the same format from `~/.codeium/windsurf/mcp_config.json`.

```json
{
  "mcpServers": {
    "qrypsol": {
      "command": "npx",
      "args": ["-y", "qrypsol", "mcp"]
    }
  }
}
```

**Claude Code:**

```bash
claude mcp add qrypsol -- npx -y qrypsol mcp
```

To use your own build, point to it with an absolute path:

```json
{
  "mcpServers": {
    "qrypsol": {
      "command": "node",
      "args": ["/absolute/path/to/QrypSol/dist/cli.js", "mcp"]
    }
  }
}
```

Then ask your agent something like "Scan this project with QrypSol and fix the critical findings". Only `qrypsol_apply_fixes` changes files. It is marked as a tool that writes, so that your agent can ask you first. The answers contain no detected secrets. Your agent sends the answers to its AI provider, like everything else it reads, and they include a few lines of code around each finding.

## Desktop app (Windows, macOS, Ubuntu)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/app-dark.webp">
  <img src="docs/img/app-light.webp" width="1280" alt="The desktop app shows the grades of a project, what to fix first and the NIST schedule">
</picture>

QrypSol Desktop has the same engine in a window. Drop a folder or a `.zip` file on it. The app then runs all checks of the project, says what to do first, and explains every finding in plain words next to your code.

The first start offers a short guide. It scans a small example project that comes with the app, so you can look around before you open your own code. You can skip it, and start it again from the side bar.

| Page | What it is for |
| --- | --- |
| Overview | Both grades, the most urgent subjects and the NIST schedule. **Export** saves the report, the fix plan, the CBOM and SARIF |
| Findings | Every problem with its code, the explanation, the steps and a fix prompt |
| Cryptography, Infrastructure, Packages | The list of algorithms, the problems in deployment files, and the state of your crypto packages |
| Server check | The TLS setup of a live website |
| Watch folder | Checks each file when you save it, and sends a notification when it adds a critical secret or weak cryptography |
| History | How the grades of a project change. It holds paths, dates, grades and counts, and never code or findings |
| Learn | All explanations, with a search |

The app follows the light or dark colours of your system. You can also choose in the settings.

### Download

The [releases page](https://github.com/Nirusan03/QrypSol/releases) has an installer for each system:

| System | File |
| --- | --- |
| Windows 10 or later | `QrypSol-<version>-win-x64.exe` |
| macOS, Apple silicon | `QrypSol-<version>-mac-arm64.dmg` |
| macOS, Intel | `QrypSol-<version>-mac-x64.dmg` |
| Ubuntu, Debian | `QrypSol-<version>-linux-amd64.deb`. Install it with `sudo apt install ./<file>` |
| Other Linux | `QrypSol-<version>-linux-x86_64.AppImage`. Make it executable, then start it |

The installers are not signed with a paid certificate yet, so the system warns you the first time:

- **Windows:** choose **More info**, then **Run anyway**.
- **macOS:** open the app once, then choose **Open Anyway** under System Settings → Privacy & Security.

`SHA256SUMS.txt` on the same page lets you check a download.

### Run it from source

This needs Node.js 22.12 or later. The app is built from the engine in `src`, so install both:

```bash
npm install
```

```bash
cd apps/desktop && npm install && npm start
```

| In `apps/desktop` | What it does |
| --- | --- |
| `npm run dev` | Starts the app and reloads the interface when you change it |
| `npm test` | Runs the tests of the app |
| `npm run pack` | Builds the app without an installer, into `release` |
| `npm run dist` | Builds the installers for your system |
| `npm run icons` | Draws all icons from `build/icon.svg` |
| `npm run smoke` | Starts the real app and uses every view. Add `-- --packaged` to test the result of `pack` |

Pushing a tag such as `v6.1.0` runs [a workflow](.github/workflows/release-desktop.yml) that builds and tests the app on Windows, macOS and Ubuntu, and attaches the installers to a GitHub release. The tag has to match the version in `package.json`. If only the last step fails, start the workflow by hand with the number of that run, and it attaches the finished installers without building them again.

The interface runs in a sandbox without access to files or the network. It can only call a fixed list of functions, for paths that you opened yourself.

## VS Code extension

The extension in [`extensions/vscode-qrypsol`](extensions/vscode-qrypsol) underlines problems when you open or save a file. The light bulb menu copies a fix prompt for your agent, or adds a `qrypsol-ignore` comment. The status bar shows both grades for the workspace.

Build it and install the file:

```bash
npm install
```

```bash
cd extensions/vscode-qrypsol && npm install && npm run package
```

```bash
code --install-extension vscode-qrypsol-7.0.0.vsix
```

It works in Cursor and Windsurf too. Choose **Extensions: Install from VSIX** in the command palette.

## Live playground

[Open the playground](https://nirusan03.github.io/QrypSol/playground.html), choose an example or paste your own code, and see the grades, the vulnerable lines and the CBOM. The engine runs inside the page. What you paste does not leave your browser, and the page is not allowed to make connections.

For a copy without a website, open `docs/playground.html` in your browser.

## GitHub code scanning

Save this as `.github/workflows/qrypsol.yml`. Findings then show up in the Security tab and next to the changed lines of a pull request.

```yaml
name: QrypSol
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # to upload the SARIF file
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: Nirusan03/QrypSol@v7
        with:
          fail-on: critical
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && hashFiles('qrypsol.sarif') != '' }}
        with:
          sarif_file: qrypsol.sarif
          category: qrypsol
```

| Input | Default | What it does |
| --- | --- | --- |
| `path` | `.` | Folder or `.zip` file to scan |
| `fail-on` | empty | Fails the job if a finding is this severe or worse. When empty, `failOn` in `.qrypsolrc.json` decides |
| `baseline` | empty | A [baseline file](#qrypsol-baseline-create-target). Findings in it are left out, so only new ones appear and can fail the job |
| `output` | `.` | Folder for the reports |
| `compliance` | empty | Adds the [compliance](#compliance) rating: `nist`, `soc2`, `iso27001`, `owasp`, a list with commas, or `all` |
| `pdf` | `false` | Set it to `true` to also write [the audit report](#the-audit-report) |
| `webhook-url` | empty | Sends a summary to this address. Pass it from a secret. See [Team notifications](#team-notifications) |
| `notify-on` | `always` | Set it to `fail` to send the summary only when the job fails |
| `harden` | `false` | Set it to `true` to also run `qrypsol harden`. Its checklist appears in the job log, not in the SARIF file |

The `sarif` output is the path of the SARIF file. This repository [checks itself](.github/workflows/qrypsol.yml) the same way, with every action pinned to a commit.

- Private repositories need GitHub Code Security for code scanning. Without it, leave out the upload step. The gate still works.
- Pull requests from forks get a read-only token, so GitHub may reject their upload.

In any other CI system, run the CLI:

```bash
npx qrypsol scan . --sarif --fail-on critical
```

## Compliance

Auditors ask which control a problem belongs to. `--compliance` answers that: every rule is linked to the controls it gives evidence for.

```bash
qrypsol scan . --compliance all
```

```text
SOC 2 Trust Services Criteria  4 fail
┌────────────────────┬────────────────────────────────────────────────┬──────────────┬──────────┐
│ Control            │ Title                                          │ Result       │ Findings │
│ CC6.1              │ Restrict access to information assets          │ FAIL         │       98 │
│ CC6.6              │ Protect against threats from outside           │ FAIL         │       36 │
└────────────────────┴────────────────────────────────────────────────┴──────────────┴──────────┘
```

| Name | Framework | What QrypSol checks |
| --- | --- | --- |
| `nist` | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) | Key establishment, signatures, hashes, ciphers and TLS, with the years 2030 (deprecated) and 2035 (disallowed) and the replacement from FIPS 203, 204 or 205 |
| `soc2` | SOC 2 Trust Services Criteria | CC6.1, CC6.6, CC6.7 and CC7.1 |
| `iso27001` | ISO/IEC 27001:2022, Annex A | Controls such as A.8.9, A.8.24 and A.8.28 |
| `owasp` | [OWASP Top 10, 2021 edition](https://owasp.org/Top10/2021/) | Categories such as A02, A03 and A05 |

Use one name, several with commas (`--compliance nist,soc2`), or `all`.

| Result | Meaning |
| --- | --- |
| Pass | QrypSol checked for this and found nothing |
| Warn | Only smaller problems, or cryptography that NIST still allows today |
| Fail | A critical or high finding. For NIST: an algorithm that is already disallowed |
| Not checked | No rule can see this from the files, for example logging or access reviews |

The same information goes into the dashboard, the CBOM (as `qrypsol:compliance:*` properties) and the SARIF file (as taxonomies). The option also checks Dockerfiles, Compose files, Kubernetes manifests and Terraform. Those findings count for the controls, not for the two grades. A baseline does not hide anything from this rating.

> [!IMPORTANT]
> This is evidence for an audit, not a certification. A scanner sees files. It cannot see your processes, your people or your running systems, and only an auditor can decide that a control is met.

### The audit report

```bash
qrypsol scan . --pdf
```

This writes `qrypsol-audit-report.pdf` for people who do not read terminal output. It has a cover with both grades and a verdict in plain English, the compliance matrix, a migration roadmap with the NIST dates 2030 and 2035, and the most severe findings with their business impact and fix. Secrets are masked, as in every report.

QrypSol writes the PDF itself. It needs no browser, no network and no extra package, and works the same on Windows, macOS and Linux. The built-in fonts of PDF cover Western European letters only, so other letters in file names or code appear as `?`.

## Team notifications

QrypSol can post a summary to a team channel after a scan. It is off until you ask for it.

1. Create an incoming webhook in Slack, Discord or Teams. You get an address.
2. Store the address as `QRYPSOL_WEBHOOK_URL`, for example in the secrets of your CI system.
3. Add `--notify`:

```bash
qrypsol scan . --fail-on high --notify slack --notify-on fail
```

| Service | Format |
| --- | --- |
| `slack` | Block Kit |
| `discord` | Embed |
| `teams` | Adaptive Card |
| `generic` | Plain JSON with `"event": "qrypsol.scan"` and a `schemaVersion`, for your own tools |

The message contains the name of the folder or repository, both grades, the number of findings per severity, the compliance results and the IDs of the five most important rules. It **never** contains code, secrets, file names or paths.

- Treat the address like a password: whoever has it can post in your channel. QrypSol never prints it. Prefer the variable to `--webhook-url`, because commands end up in shell history and logs.
- The address must start with `https://`, and QrypSol does not follow redirects.
- If the service is down, the scan still finishes and the gate still decides the exit code.

## Configuration

QrypSol reads two optional files from the folder that you scan. All commands follow them, and so do the extension, the desktop app and the MCP tools.

`.qrypsolrc.json`:

```json
{
  "failOn": "high",
  "disabledRuleIds": ["web/cors-wildcard", "secret/generic"],
  "exclude": ["examples/", "**/*.snap"],
  "rulesFile": "security/my-rules.yml"
}
```

| Setting | What it does |
| --- | --- |
| `failOn` | The threshold for `scan`, `diff`, `deps`, `harden`, `agent-audit`, `certs`, `history` and `attest`. `--fail-on` overrides it |
| `disabledRuleIds` | Rules to turn off. `web/*` turns off a whole group. `ruleIds` is accepted as another name |
| `exclude` | Paths to leave out, with `.gitignore` patterns |
| `rulesFile` | A file with [your own rules](#your-own-rules), relative to this file |

A misspelled setting or rule ID stops the scan with an error, so a typo cannot quietly open the gate.

`.qrypsolignore` uses the syntax of `.gitignore`, including `!` to bring a path back:

```gitignore
# Test data that is vulnerable on purpose
test-fixtures/
!test-fixtures/README.md
```

### Your own rules

Write rules for your team in a YAML file, and pass it with `--rules` or name it as `rulesFile`:

```yaml
rules:
  - id: no-console-token
    title: Token written to the log
    severity: high
    category: security
    pattern: 'console\.log\([^)]*token'
    fileGlobs: ['*.ts', '*.js']
    message: Logs are kept for years, and many people can read them.
    remediation:
      - Remove the token from the message.
```

```bash
qrypsol scan . --rules ./my-rules.yml
qrypsol scan . --rules cnsa-2.0 --rules agent-safety
```

Three packs are part of QrypSol. Use them by name, or copy one from [`policies`](policies) as a start:

| Pack | What it finds |
| --- | --- |
| `cnsa-2.0` | Everything that is not part of CNSA 2.0, the rules of the NSA for national security systems. ML-KEM-768 and SHA-256 are reported too |
| `agent-safety` | Risky settings and calls in agent code |
| `sql-injection-lite` | Queries that are put together from texts and variables, in JavaScript, TypeScript, Python, Go, Java, Kotlin, PHP, Ruby and C# |

- Every key above is required. `ignoreCase`, `includeComments`, `secret`, `replacement` and `cwe` are optional. A misspelled key stops the scan.
- A pattern sees one line at a time, and lines that are only a comment are left out.
- A pattern that could take very long on a hostile line is refused, with the reason. An example is `(a+)+`.
- In reports the rule is called `policy/no-console-token`. It counts for `--fail-on`, and not for the two grades, so that grades stay comparable between projects.

### Silencing one line

Put a comment at the end of the line, or alone on the line above. Rule IDs limit it to those rules, and the rest of the text is your reason:

```ts
const etag = createHash('md5').update(body).digest('hex'); // qrypsol-ignore pqc/md5 cache key, not a security use
```

```python
# qrypsol-ignore pqc/sha1 Git object IDs are SHA-1
object_id = hashlib.sha1(header + body).hexdigest()
```

This works with the comment signs `//`, `#`, `/*`, `<!--`, `--`, `;` and `*`.

Nothing disappears without a trace. The reports say how many findings are hidden, how many paths are excluded and which rules are off. Hidden secrets are still masked, and the CBOM still lists a silenced algorithm.

> [!IMPORTANT]
> Whoever can change these files or add these comments can hide a problem. Review them like code, for example with a `CODEOWNERS` entry for `.qrypsolrc.json` and `.qrypsolignore`.

## What it detects

**Secrets and hygiene**

- API keys and tokens from OpenAI, Anthropic, AWS, Stripe, GitHub, Supabase and Slack
- Random-looking values assigned to names such as `password`, `secret` or `api_key`
- PEM private keys
- `eval()`, `dangerouslySetInnerHTML`, shell commands built from variables, and CORS that allows every origin
- TLS certificate checks that are turned off, such as `rejectUnauthorized: false`, `InsecureSkipVerify: true` or `verify=False`

**Post-quantum readiness**

- RSA, ECDSA, ECDH, DSA, Diffie-Hellman, Ed25519 and X25519, in key generation, signatures, key exchange and certificates
- JWTs signed with `RS*`, `ES*`, `PS*` or `EdDSA`
- MD5, SHA-1, DES, 3DES, RC4 and Blowfish, and AES in ECB mode
- SSLv3, TLS 1.0, 1.1 and 1.2, weak cipher suites, and key exchange pinned to classical groups

**AI agents and MCP servers**

- Tools that run commands, queries or file writes with unchecked input, model output that is run as code, and open servers. See [`qrypsol agent-audit`](#qrypsol-agent-audit-path)

**Certificates and keys**

- Short keys, old signatures and end dates. See [`qrypsol certs`](#qrypsol-certs-path)

**Crypto packages**

- Vulnerable, abandoned and quantum-vulnerable packages from npm, PyPI, Go and crates.io. See [`qrypsol deps`](#qrypsol-deps-path)

JavaScript and TypeScript are parsed into a syntax tree. QrypSol follows renamed imports, `require`, constants, enums, `promisify` and calls that span many lines, so it reports this:

```ts
import { createHash as fingerprint } from 'node:crypto';
const LEGACY = { digest: 'md5' };
fingerprint(LEGACY.digest); // reported as MD5
```

It ignores the same text in comments and strings.

The other languages are matched with patterns that work on code, not on lines. They ignore comments and strings, follow import aliases and simple constants, and read calls that span lines.

### Language support

| Language | Secrets | Cryptography | Recognises |
| --- | --- | --- | --- |
| JavaScript, TypeScript, JSX, TSX, and scripts in Vue, Svelte and HTML | Yes | Syntax tree | `node:crypto`, Web Crypto, TLS options and JWT libraries |
| Python | Yes | Patterns | `cryptography`, PyCryptodome, `hashlib`, `ssl` and PyJWT |
| Go | Yes | Patterns | `crypto/*`, `crypto/tls` versions and `InsecureSkipVerify`, `golang-jwt`, `go-jose` and `jwx` |
| Java, Kotlin | Yes | Patterns | `KeyPairGenerator`, `KeyAgreement`, `Signature`, `Cipher`, `MessageDigest`, `SSLContext`, Commons Codec, Guava and JWT libraries |
| Rust | Yes | Patterns | RustCrypto crates, `ring`, `aws-lc-rs`, `openssl`, `native-tls`, `rustls` and `reqwest` |
| PHP | Yes | Patterns | `md5()`, `sha1()`, `hash()`, `openssl_*`, `sodium_*`, `phpseclib`, `firebase/php-jwt`, cURL and Guzzle |
| Ruby | Yes | Patterns | `OpenSSL::PKey`, `OpenSSL::Cipher`, `OpenSSL::SSL`, `Digest` and `ruby-jwt` |
| Dockerfiles, shell scripts, Nginx, Apache, HAProxy, YAML, Terraform, `.env`, PEM and other config | Yes | Patterns | TLS versions, cipher suites, curves, keys and certificates |
| C, C++, C#, Swift and other languages | Yes | **No** | |

When a project contains files from the last row, every report says so. A good quantum grade does not cover them.

QrypSol skips `node_modules`, `.git`, `dist`, `build`, `.next`, `venv`, `__pycache__` and similar folders, binary files, symbolic links, and files over 2 MB. Like any static scanner, it can miss things and raise false alarms. In [15 popular projects](docs/BENCHMARKS.md), 7.3% of the findings were wrong, and those are fixed. A scan reads the files of today, and [`qrypsol history`](#qrypsol-history-path) the old commits. Among your dependencies it knows only crypto packages.

## Scores

Security hygiene and quantum readiness are scored separately, from 0 to 100, with a grade from A+ to F. Each type of problem lowers the score once by its severity, and repeats lower it by less and less. The worst open finding also caps the score:

| Worst open finding | Best possible score | Best possible grade |
| --- | --- | --- |
| Critical | 59 | F |
| High | 79 | C+ |
| Medium | 92 | A- |
| Low | 98 | A+ |

## Why post-quantum, and why now

A large enough quantum computer will break RSA, elliptic-curve and Diffie-Hellman cryptography at every key size. Attackers can record encrypted traffic today and decrypt it later, so **key exchange is the urgent part**. Signatures can follow.

NIST has set the dates. [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) deprecates these algorithms after 2030 and disallows them after 2035.

| Today | Move to |
| --- | --- |
| RSA, ECDH, X25519 or Diffie-Hellman for key exchange | ML-KEM-768 (FIPS 203), hybrid with X25519 |
| RSA, ECDSA or Ed25519 signatures | ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) |
| TLS 1.2 and older | TLS 1.3 with X25519MLKEM768 |
| MD5, SHA-1 | SHA-256 or SHA-384 |
| DES, 3DES, RC4 | AES-256-GCM |

A hybrid runs a classical and a post-quantum algorithm together, and stays safe while either one holds. The fix plan includes working hybrid examples for Node.js and Nginx.

### The CBOM

A cryptographic bill of materials lists every algorithm in your code, where it is, and whether it survives a quantum computer. It is where a migration starts, because you cannot replace what you have not found. This is a shortened entry:

```json
{
  "type": "cryptographic-asset",
  "name": "ECDH P-384",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": { "primitive": "key-agree", "curve": "P-384", "nistQuantumSecurityLevel": 0 }
  },
  "evidence": { "occurrences": [{ "location": "server.ts", "line": 55 }] },
  "properties": [
    { "name": "qrypsol:quantumStatus", "value": "vulnerable" },
    { "name": "qrypsol:nistReplacement", "value": "ML-KEM-768 (FIPS 203), hybrid with X25519" }
  ]
}
```

The status is `vulnerable` (broken by a quantum computer), `weak` (already unsafe today) or `quantum-safe`. The test suite validates the file against the official CycloneDX 1.6 schema.

## Using the fix plan

Open your agent in the project and point it at the file:

```text
Follow CLAUDE_SECURITY_FIX.md. Start with priority 1 and stop after each priority so I can review.
```

Findings are grouped by priority, with file paths, line numbers, code, the reason and the steps to fix each one. The plan tells the agent to treat quoted code as data, to ask before it changes a wire format, a token format or stored data, and not to silence a finding without your agreement.

## AI patches (optional)

`--ai-fix` asks an AI provider for suggested diffs for up to five critical or high findings, and adds them to the fix plan. It uses your own key:

```bash
export ANTHROPIC_API_KEY=...   # or OPENAI_API_KEY
qrypsol scan . --ai-fix
```

- **What is sent:** for each of those findings, the rule, severity, file path, line number and a few lines of code. Detected secrets are replaced with `[REDACTED]` first.
- **Without a key,** the scan finishes as usual and prints a hint.
- **If the request fails,** you still get every report.
- **Models:** `claude-opus-5-6` or `gpt-6.3-astra`. Change them with `QRYPSOL_ANTHROPIC_MODEL` or `QRYPSOL_OPENAI_MODEL`. Claude Opus 5.6 requires 30-day data retention, so pick another model if your organization uses zero data retention.

Review every patch before you apply it.

## Privacy

QrypSol has no telemetry and no update checks. That also holds for the desktop app, the extension and the playground. It uses the network in three cases, and you start all of them:

- `probe` connects to the server you name. The desktop app and the MCP tool `qrypsol_probe_tls` do the same.
- `--ai-fix` sends redacted snippets to the provider whose key you set.
- `--notify` and `--webhook-url` send grades, counts and rule IDs to the address you set. No code and no file names.

`diff`, `guard`, `history` and `attest` work with the repository on your disk. They turn off everything in Git that could use a network, and everything that could start a program because the settings of a project ask for it, such as filters. Nothing is sent when you sign.

Detected secrets are masked in every report, including the SARIF file, the PDF, the diffs of `fix` and the output of `harden`, `history` and `guard`. The backups of `fix` hold your original files, and they stay on your machine. A secret that QrypSol does not recognise cannot be masked, so read a report before you share it.

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
npm run site         # after a change to the output, the options or the texts: builds the website in docs
npm run playground   # after a change to the engine: updates docs/playground.js
npm run advisories   # updates the list of known vulnerabilities from osv.dev
```

The last command is for maintainers and is the only one that needs a network. It sends the names of the packages on the list, and nothing about your projects.

| Path | Contents |
| --- | --- |
| `src/engine` | File walker, syntax tree analysis, language patterns, configuration and scoring |
| `src/engine/deps` | Readers for dependency files, the list of crypto packages and the known vulnerabilities |
| `src/engine/iac` | Readers and checks for Dockerfiles, YAML and Terraform |
| `src/engine/agent` | The checks for AI agents, their tools and MCP servers |
| `src/engine/policy` | Your own rules: the file format, the check of patterns and the matching |
| `src/certs` | Reads certificates, keys and SSH keys |
| `src/history` | Reads old commits and finds secrets in them |
| `src/attest` | Signs the result for a commit, and checks a signature |
| `src/bench` | Measures the cryptography of Node.js |
| `policies` | The rule packs that come with QrypSol |
| `src/fixer` | The rules of `qrypsol fix`, the syntax check, backups and rollback |
| `src/compliance` | Links between rules and the controls of NIST, SOC 2, ISO 27001 and OWASP |
| `src/pdf` | Writes the PDF without a browser |
| `src/notify` | Messages for Slack, Discord, Teams and other webhooks |
| `src/workspace` | Finds the projects of a monorepo and combines their results |
| `src/diff` | Reads `git diff` and finds what is new |
| `src/mcp` | The MCP server and its tools |
| `src/guard` | The pre-commit hook and the check of staged files |
| `src/reporters` | Terminal, CBOM, SARIF, Markdown and HTML output |
| `src/ui` | The look that everything shares: colours for light and dark, the logo, and the parts of the terminal output |
| `src/explain` | The explanations for beginners |
| `src/commands` | One file for each command |
| `src/ai` | `--ai-fix` |
| `action.yml` | The GitHub Action |
| `apps/desktop` | The desktop app. Its packages, Electron among them, stay out of the command line tool |
| `extensions/vscode-qrypsol` | The VS Code extension |
| `playground` | Source of the playground |
| `site` | Source of the website. `npm run site` builds the pages |
| `docs` | The built website with the playground. To publish it, open Settings → Pages and choose the `/docs` folder of `main` |
| `test-fixtures/vulnerable-app` | A small app with planted problems. Every credential in it is fake |
| `test-fixtures/agent-app` | A small AI agent, once broken and once repaired |

## Contributing

Bug reports, new rules and better explanations are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) shows how to start. Report security problems in QrypSol itself as described in [SECURITY.md](SECURITY.md). [CHANGELOG.md](CHANGELOG.md) lists what is new in each version. [ROADMAP.md](ROADMAP.md) lists what is planned.

## License

[MIT](LICENSE)

The vulnerability data comes from [OSV](https://osv.dev), which collects it from the GitHub Advisory Database, the PyPA Advisory Database and the Go Vulnerability Database ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) and from RustSec (CC0). Severities and version ranges are shortened to one line each.
