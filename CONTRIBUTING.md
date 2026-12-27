# Contributing to QrypSol

Thank you for helping. Bug reports, new rules, better explanations and fixes for wrong findings are all welcome.

## Before you start

- For a bug or an idea, [open an issue](https://github.com/Nirusan03/QrypSol/issues/new/choose) first. Small fixes can go straight to a pull request.
- For a security problem in QrypSol itself, follow [SECURITY.md](SECURITY.md). Do not open a public issue.

## Set up

You need Node.js 22.12 or later.

```bash
git clone https://github.com/Nirusan03/QrypSol.git
cd QrypSol
npm install
npm run build
npm test
```

[TESTING.md](TESTING.md) shows how to start the website, the desktop app and the VS Code extension. The [README](README.md#development) lists what is in each folder.

## Principles

These hold for every change:

1. **Local first.** Code never leaves the machine. A feature that uses the network has to be asked for by the user, and the README has to say what it sends.
2. **No secret in any output.** Findings carry redacted text only. A new report needs a test that looks for the secrets of the test app in it.
3. **Patterns run in linear time.** A scanner reads files that somebody else wrote. Avoid nested quantifiers, and add slow input to `tests/performance.test.ts`.
4. **Say what was not checked.** A high grade must never hide a gap. Use `coverageNotes` when a scan leaves something out.
5. **Plain words.** Messages say what is wrong, why it matters and what to do next.

## Add a rule

1. Describe the rule in `src/engine/rules/catalog.ts`: title, severity, reason and steps to fix it.
2. Detect it. JavaScript and TypeScript use the syntax tree in `src/engine/ast.ts`. Other languages have a file in `src/engine/rules`.
3. Map it to the compliance controls in `src/compliance/mapping.ts`.
4. Explain it for beginners in `src/explain/topics.ts`. A test fails when a rule has no explanation.
5. Add tests for code that has to be found, and for similar code that must not be.
6. Add an example to `test-fixtures/vulnerable-app` when it shows something new. Use made-up credentials only.

## Commits and pull requests

- Work on a branch, such as `feat/swift-support` or `fix/false-alarm-in-comments`.
- Write [Conventional Commits](https://www.conventionalcommits.org): `feat(engine): detect weak hashes in Swift`. One commit is one idea.
- Run these before you push:

```bash
npm run typecheck
npm run build
npm test
```

- After a change to the output, the options or the texts, run `npm run site`. After a change to the engine, run `npm run playground`. The tests tell you when one of them is missing.
- Say in the pull request what changes for the user, and how you tested it.

By contributing, you agree that your work is published under the [MIT license](LICENSE), and that you follow the [code of conduct](CODE_OF_CONDUCT.md).
