# Security policy

## Supported versions

| Version | Security fixes |
| --- | --- |
| 6.x | Yes |
| Older | No. Please upgrade |

## Report a vulnerability

Please do not open a public issue for a security problem in QrypSol.

1. Go to the [Security tab](https://github.com/Nirusan03/QrypSol/security) of this repository.
2. Choose **Report a vulnerability**. Only the maintainers can read your report.
3. Describe what an attacker can do, the version you use, and the smallest example that shows it. Replace real credentials with made-up ones.

You get an answer as soon as possible. When the problem is confirmed, we agree with you on a date to publish the fix, and name you in the release notes if you like.

## What counts

QrypSol reads code that it does not trust, so these are vulnerabilities:

- A scanned file or archive that runs code, writes outside the output folder or reads outside the project
- A detected secret that appears in a report, a message, a log or the clipboard
- A connection that the user did not ask for
- A file that makes a scan run for minutes or use up the memory
- A way to change files with `qrypsol fix` that the preview does not show, or a rollback that restores something else
- An escape from the sandbox of the desktop app

These are ordinary bugs. Please [open an issue](https://github.com/Nirusan03/QrypSol/issues/new/choose):

- A weakness in your code that QrypSol does not find
- A finding that is wrong

The files in `test-fixtures` are vulnerable on purpose, and every credential in them is fake.
