# Changelog

## 7.0.0

Same version number as the command line tool. The built-in rules are unchanged. New in the command line tool: `qrypsol agent-audit`, `attest`, `history`, `certs` and `bench`.

- Shows findings of your own rules, when `rulesFile` in `.qrypsolrc.json` names a file with them.

## 6.1.0

- Fewer false alarms. Tokens that have expired, made-up values such as `abc123`, Python methods called `eval` and X25519 inside a hybrid with ML-KEM are no longer reported.

## 6.0.1

Same version number as the command line tool. The extension is unchanged.

## 6.0.0

Same version number as the command line tool. The rules are unchanged. New in the command line tool: `qrypsol fix` repairs well-known problems.

- Links each rule to an explanation in plain words.

## 5.0.0

Same version number as the command line tool. The rules and the extension are unchanged.

## 3.0.0

First release. Uses the same rules as the QrypSol command line tool 3.0.0.

- Underlines findings in open and saved files.
- Quick fixes to copy a fix prompt for an AI agent and to suppress a line.
- Security and quantum readiness grades in the status bar.
