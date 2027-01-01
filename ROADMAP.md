# Roadmap

What QrypSol does not do yet. The [README](README.md) describes only what works today.

There are no dates here, because one person maintains QrypSol. A comment or a thumbs-up on an issue helps to decide what comes next.

## Next

| Plan | Why |
| --- | --- |
| Publish the VS Code extension on the [Marketplace and Open VSX](https://github.com/Nirusan03/QrypSol/issues/5) | Today you have to build it. The workflow is ready |
| Treat test code differently | In [15 real projects](docs/BENCHMARKS.md), 74% of the findings were in tests. They are correct, but they should not decide the grade |
| [SQL built from variables](https://github.com/Nirusan03/QrypSol/issues/9) | It leads to SQL injection. The rule pack `sql-injection-lite` sees one line at a time. The next step is to follow a value through the file |
| Agent tools across several files | `qrypsol agent-audit` follows a value inside one file. Larger agents check the input in another one |

## Later

| Plan | Why |
| --- | --- |
| Changes inside of merge commits | `qrypsol history` does not read them yet. A secret that was only added while merging is missed |
| Agents, certificates and history in the desktop app | They are commands and MCP tools today |
| [Cryptography in C, C++, C# and Swift](https://github.com/Nirusan03/QrypSol/issues/7) | These files are checked for secrets only, and every report says so |
| [Automatic fixes for Go and Java](https://github.com/Nirusan03/QrypSol/issues/10) | `qrypsol fix` changes JavaScript, TypeScript, Python, Nginx and Dockerfiles |
| [Helm charts](https://github.com/Nirusan03/QrypSol/issues/12) | Templates are not valid YAML. Until then, run `helm template` first and check the result |
| [Signed desktop installers](https://github.com/Nirusan03/QrypSol/issues/6) | Windows and macOS warn about them, because certificates cost money |
| [Letters outside Western Europe in the PDF](https://github.com/Nirusan03/QrypSol/issues/11) | Names in Tamil, Sinhala, Greek, Cyrillic or Chinese appear as `?` |

## Not planned

- **An account, a cloud service or statistics about users.** Your code stays on your machine.
- **A replacement for Semgrep, Gitleaks or Trivy.** The [comparison](README.md#how-qrypsol-compares) shows when to use which.

Do you want to build one of these? [CONTRIBUTING.md](CONTRIBUTING.md) shows how to start, and each issue lists what is needed.
