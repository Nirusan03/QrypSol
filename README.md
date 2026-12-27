# QrypSol

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node.js 20+](https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js&logoColor=white)](https://nodejs.org)
[![CBOM: CycloneDX 1.6](https://img.shields.io/badge/CBOM-CycloneDX%201.6-6f42c1)](https://cyclonedx.org/capabilities/cbom/)
[![Runs locally](https://img.shields.io/badge/your%20code-stays%20local-2ea44f)](#privacy)

QrypSol finds leaked secrets, unsafe patterns and cryptography that a quantum computer will break. It then writes a fix plan that your AI coding agent can follow.

It runs on your machine and never uploads your code.

| Command | What it does |
| --- | --- |
| [`qrypsol scan`](#qrypsol-scan-target) | Checks JavaScript, TypeScript, Python and configuration files, and writes the fix plan, a dashboard and a CBOM |

## Privacy

QrypSol has no telemetry and no update checks. It uses the network in two cases, and you start both of them:

- `--ai-fix` sends redacted snippets to the provider whose key you set.

Detected secrets are masked in every report. A secret that QrypSol does not recognise cannot be masked, so read a report before you share it.

## License

[MIT](LICENSE)

