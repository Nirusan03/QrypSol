# Changelog

What is new in each version of QrypSol. Versions follow [Semantic Versioning](https://semver.org). The command line tool, the desktop app and the VS Code extension share one number.

## 7.0.0

### Added

- `qrypsol agent-audit` checks AI agents, their tools and MCP servers: shell commands, queries and file writes with unchecked input, model output that is run as code, prompt injection, keys in settings files, and servers that are open to the network.
- `qrypsol attest` scans a commit and signs the result with Ed25519 or ML-DSA-65. `qrypsol verify` checks it without a network, and refuses a file in which a single character was changed.
- `qrypsol history` finds secrets in old Git commits, and says whether the newest commit still has them.
- `qrypsol certs` checks certificates, key files and SSH keys for short keys, old signatures, end dates and quantum-vulnerable algorithms. `--cbom` writes them as CycloneDX 1.6.
- `qrypsol bench` measures RSA, ECDSA, Ed25519 and X25519 next to ML-DSA-65 and ML-KEM-768 on your computer.
- Your own rules in a YAML file, with `--rules` or `rulesFile`. Three packs are included: `cnsa-2.0`, `agent-safety` and `sql-injection-lite`.
- The MCP tools `qrypsol_agent_audit`, `qrypsol_audit_certs` and `qrypsol_scan_history`.
- Explanations in plain words for every new finding.

### Fixed

- `qrypsol diff` skipped changed files with a space and a quote or a letter outside of ASCII in their name.

### Security

- `qrypsol diff` and `qrypsol guard run` let the Git settings of a project start a program. Git does not copy these settings with `git clone`, but a folder or archive from someone else can contain them. No command follows them any more. If you use version 6 on projects that you got in such a way, please update.
- No command downloads missing files of a partial clone. QrypSol says which Git command gets them.

## 6.1.0

### Added

- [Results on 15 popular open source projects](docs/BENCHMARKS.md), with the time, the false alarms and what these numbers don't say.
- A comparison with Semgrep, Gitleaks and Trivy in the README, and a [roadmap](ROADMAP.md).
- Workflows that publish to npm, the Visual Studio Marketplace and Open VSX when a version is tagged. The npm package shows where and how it was built.
- ML-KEM and its hybrids with X25519 and X448 in Python show up in the CBOM.

### Changed

- The desktop app has the same version number as the command line tool. Built from source, it was still called 4.0.0.

### Fixed

- False alarms for expired tokens, made-up values, Python methods called `eval`, tests of a CORS header, responses copied from `curl`, X25519 inside a hybrid with ML-KEM, and uses of SHA-1 that protect nothing.
- The release workflow attaches the installers to the release. The upload failed after all three builds had passed.

## 6.0.1

### Fixed

- The desktop installers are published again. Version 6.0.0 has none, because the release test read files that Windows keeps locked while the app is running.

## 6.0.0

### Added

- `qrypsol fix` repairs well-known problems with fixed rules: old hashes and TLS versions, open CORS, missing Nginx headers, containers that run as root, and secrets in code. It shows a diff first, saves a backup, checks the syntax of every patched file, and can undo each run.
- `qrypsol explain` says in plain words what a finding means, why it matters and how to fix it. The report, the website, the VS Code extension and the desktop app show the same texts.
- The MCP tools `qrypsol_preview_fixes` and `qrypsol_apply_fixes`.
- A website with a tutorial, a reference of all commands and an explanation of every finding.

### Changed

- One look for the terminal, the report, the website and the desktop app, in light and dark.
- The report starts with a verdict and the three most urgent subjects.
- The desktop app has a side bar, a guide for the first start, and pages for cryptography, infrastructure and packages.

### Fixed

- Progress messages no longer print without end in terminals that report a width of 0, as in some containers.

## 5.0.0

### Added

- `--compliance` rates a project against NIST IR 8547, SOC 2, ISO 27001 and the OWASP Top 10, in every report.
- `--pdf` writes an audit report for managers, clients and auditors, without a browser.
- `--notify` sends grades and counts to Slack, Discord, Teams or any other webhook. It never sends code or file names.
- `qrypsol scan-workspace` scans every project of a monorepo and ranks them.
- Inputs of the GitHub Action for compliance, the audit report and notifications.

## 4.0.0

### Added

- QrypSol Desktop for Windows, macOS and Linux, with the same engine in a window.
- A watch mode in the app that checks each file when it is saved.
- A release workflow that builds and tests the installers on all three systems.

## 3.0.0

### Added

- `qrypsol mcp`, a local Model Context Protocol server with four tools.
- `qrypsol diff` checks only the lines that changed since a branch or commit.
- `qrypsol baseline` records known findings, so that a gate fails only on new ones.
- `qrypsol deps` finds vulnerable, abandoned and quantum-vulnerable crypto packages, without a network.
- The VS Code extension, and a playground that runs in the browser.

## 2.0.0

### Added

- Rules for Go, Java, Kotlin, Rust, PHP and Ruby.
- SARIF 2.1.0 output, `--fail-on` as a gate, and a reusable GitHub Action.
- `qrypsol guard` stops commits that contain critical secrets or new quantum-vulnerable cryptography.
- `qrypsol harden` checks Dockerfiles, Compose files, Kubernetes manifests and Terraform.
- `.qrypsolrc.json`, `.qrypsolignore` and `qrypsol-ignore` comments.

## 1.0.0

### Added

- `qrypsol scan` finds leaked secrets, unsafe patterns and quantum-vulnerable cryptography in JavaScript, TypeScript, Python and configuration files. It parses JavaScript and TypeScript, so aliases and calls over several lines are found too.
- Two grades from A+ to F: security hygiene and quantum readiness.
- A dashboard, a fix plan and a cryptographic bill of materials in CycloneDX 1.6.
- `qrypsol probe` checks the TLS setup, certificate and security headers of a live server.
