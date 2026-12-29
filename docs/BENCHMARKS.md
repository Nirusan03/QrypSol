# Results on real projects

We ran QrypSol on 15 popular open source projects in JavaScript, TypeScript, Python, Go, Java and Kotlin, and compared every finding with the code.

| | |
| --- | --- |
| Checked | 14,547 files in projects with 2.66 million lines |
| Time | 7.6 seconds for all 15, about 1,900 files per second |
| Findings | 659 |
| False alarms | 48, which is 7.3% |
| After the fixes | 611 findings, and none of the 48 false alarms |

All 48 false alarms are fixed. The tests in [`tests/real-world.test.ts`](../tests/real-world.test.ts) keep them from coming back.

## By project

| Project | Language | Commit | Files | Time | Findings | False alarms | Findings now |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| [expressjs/express](https://github.com/expressjs/express) | JavaScript | `2b40687138` | 223 | 0.21 s | 0 | 0 | 0 |
| [axios/axios](https://github.com/axios/axios) | JavaScript | `e9c14fc86c` | 530 | 0.57 s | 32 | 0 | 32 |
| [auth0/node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | JavaScript | `b924272f29` | 84 | 0.07 s | 72 | 4 | 68 |
| [nestjs/nest](https://github.com/nestjs/nest) | TypeScript | `258a85c2d4` | 2,862 | 2.66 s | 40 | 5 | 35 |
| [psf/requests](https://github.com/psf/requests) | Python | `c184a0aa73` | 124 | 0.04 s | 26 | 0 | 26 |
| [pallets/flask](https://github.com/pallets/flask) | Python | `49943b5a94` | 231 | 0.07 s | 9 | 0 | 9 |
| [django/django](https://github.com/django/django) | Python | `1c6bee038b` | 5,738 | 2.41 s | 39 | 9 | 30 |
| [paramiko/paramiko](https://github.com/paramiko/paramiko) | Python | `e93073265b` | 193 | 0.08 s | 54 | 4 | 50 |
| [gin-gonic/gin](https://github.com/gin-gonic/gin) | Go | `83c3daf634` | 136 | 0.04 s | 6 | 0 | 6 |
| [caddyserver/caddy](https://github.com/caddyserver/caddy) | Go | `63fe2f3ccf` | 791 | 0.29 s | 57 | 1 | 56 |
| [golang-jwt/jwt](https://github.com/golang-jwt/jwt) | Go | `fbcecfe98d` | 82 | 0.02 s | 150 | 7 | 143 |
| [cli/cli](https://github.com/cli/cli) | Go | `19a8e68426` | 1,669 | 0.71 s | 40 | 17 | 23 |
| [google/gson](https://github.com/google/gson) | Java | `e44a74aa31` | 319 | 0.08 s | 0 | 0 | 0 |
| [jwtk/jjwt](https://github.com/jwtk/jjwt) | Java | `fb71496164` | 733 | 0.12 s | 49 | 0 | 49 |
| [square/okhttp](https://github.com/square/okhttp) | Kotlin, Java | `1848f90113` | 832 | 0.20 s | 85 | 1 | 84 |

**A finding here is not a vulnerability in the project.** Libraries for tokens, SSH and HTTP have to support RSA, elliptic curves and self-signed certificates. QrypSol lists them, because whoever plans the move to post-quantum cryptography needs that list.

## What was wrong, and what changed

| False alarm | Count | Found in | QrypSol now |
| --- | ---: | --- | --- |
| A server response, pasted from `curl` into a text, was taken for a CORS setting | 14 | GitHub CLI | Skips lines that `curl` marks with `<` |
| A login token (JWT) that expired | 11 | jsonwebtoken, golang-jwt | Reads the expiry date. Nobody can use such a token |
| A made-up value such as `abc123` or `1bcdefghij2bcdefghij` | 5 | GitHub CLI, Django | Recognises text that follows the alphabet |
| A test that checks a CORS header | 5 | NestJS | Knows `expect(…)` from code that sets the header |
| A Python method with the name `eval` | 4 | Django | Knows a definition from a call |
| `sha1().digest_size`, which hashes nothing | 3 | Paramiko, Django | Skips it |
| X25519 inside a hybrid with ML-KEM | 2 | Paramiko | Records the hybrid as quantum-safe |
| The name of a constant, such as `FORBIDDEN_VALUE2` | 2 | Django | Skips it |
| SHA-1 in the WebSocket handshake, which the standard demands | 1 | Caddy | Skips it |
| `username:password` in Base64 | 1 | OkHttp | Decodes it first |

The hybrid was the worst of them. Paramiko does exactly what QrypSol recommends, and was told to change it.

Every fix has a second test with similar code that is dangerous and still has to be found. An expired token is ignored, for example, while one without an expiry date is not.

## What the other findings are

| Where | Findings | Share |
| --- | ---: | ---: |
| Tests and test data | 453 | 74% |
| The product itself, its scripts and its configuration | 130 | 21% |
| Documentation, examples and samples | 28 | 5% |

**Most findings are correct, but in tests.** A private key in a test folder is a real key, and QrypSol can't know that nobody uses it. These findings still lower the grade: axios gets an F for security, and all 32 of its findings are in tests. To leave tests out, add a line to `.qrypsolignore`:

```text
tests/
```

**Some findings need a person to decide.** Django has to offer `MD5()` in SQLite, because its users expect that function in a database. GitHub CLI uses SHA-1 because Git does. The findings are right, and so is the code. A comment with `qrypsol-ignore` and the reason settles such a case.

## How we measured

- **When and where:** 30 December 2026, on an Apple M4 with 16 GB of memory and Node.js 22.14. Each project was cloned with `--depth 1`.
- **Time:** the middle one of three scans, including Dockerfiles, Compose files, Kubernetes and Terraform. It does not include the start of the program and the writing of the reports. With both, Django takes 2.7 seconds and 300 MB of memory, and NestJS 3.2 seconds and 530 MB.
- **Findings:** from `qrypsol scan`, plus 17 from the infrastructure check.
- **Lines:** all text files in Git, including documentation.
- **False alarm:** the finding says something about the code that is not true, or reports a secret that can't be one. A correct finding in a test does not count as a false alarm.
- **Test, product or documentation:** decided by the path of the file.

To repeat one of them:

```bash
git clone --depth 1 https://github.com/paramiko/paramiko
```

```bash
npx qrypsol scan paramiko
```

## What these numbers don't say

- **They don't show what QrypSol misses.** For that, somebody would have to know every problem in these projects.
- **The 7.3% is the fair number.** The rules were improved with these 15 projects, so a new project can still bring new false alarms.
- **One review.** Nobody checked the decisions a second time, and some of them can be argued about.
- **These are well-kept projects**, and several are cryptography libraries. An ordinary app will look different.

Did QrypSol report something that is wrong? [Open an issue](https://github.com/Nirusan03/QrypSol/issues/new/choose) with the line of code. Remove real secrets first.
