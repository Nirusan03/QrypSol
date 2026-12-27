import { describe, expect, it } from 'vitest';
import { auditFiles } from '../src/engine/iac/index.js';
import { PathFilter } from '../src/engine/ignore.js';
import { scanFile } from '../src/engine/index.js';
import { readSuppressions } from '../src/engine/suppress.js';

/**
 * Each shape once took time proportional to the square of its length, so one crafted file could hang a scan.
 * At this size the old patterns needed well over ten seconds, and the current ones need a fraction of one.
 */
const SIZE = 300_000;
const LIMIT_MS = 4_000;

describe('files built to slow the scanner down', () => {
  it.each([
    ['nginx.conf', '', '\n'],
    ['nginx.conf', '', 'ssl_protocols '],
    ['.env', '', 'eyJa.'],
    ['.env', '', 'sk-'],
    ['.env', '', 'password="abc123x"\n'],
    ['a.yml', '', 'api_key: '],
    ['a.yml', '', 'TLSv1.1'],
    ['a.yml', 'cipher', ' '],
    ['a.yml', 'Access-Control-Allow-Origin', ' '],
    ['a.py', 'algorithm=', ' '],
    ['a.py', '', 'import hashlib as h\n'],
    ['a.vue', '', '<script '],
    ['a.vue', '', '<script>'],
    ['a.pem', '', '-----BEGIN PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAA\n'],
    ['Dockerfile', '', 'openssl dgst '],
    ['a.tf', '', 'token="'],
    ['a.tf', '', `token${' '.repeat(40)}`],
    ['a.py', 'get(', 'verify=False,'],
    ['a.go', '', 'md5.New('],
    ['a.go', '', 'curve := elliptic.P256()\n'],
    ['a.java', '', 'KeyPairGenerator.getInstance("RSA");'],
    ['a.java', '', 'checkServerTrusted('],
    ['a.kt', '', '"${'],
    ['a.kt', '', '/*'],
    ['a.rs', '', 'use a::{'],
    ['a.rs', '', 'r#"'],
    ['a.php', '<?php ', 'openssl_pkey_new($a'],
    ['a.php', '<?php ', '<<<A\n'],
    ['a.rb', '', '"#{'],
    ['a.rb', '', '<<~A\n'],
  ])('%s: %j followed by many %j', (path, prefix, unit) => {
    const content = prefix + unit.repeat(Math.ceil(SIZE / unit.length));
    const started = performance.now();
    scanFile({ path, content });
    expect(performance.now() - started).toBeLessThan(LIMIT_MS);
  });
  it.each([
    ['docker-compose.yml', 'services:\n', '  a: &a\n    <<: *a\n'],
    ['docker-compose.yml', '', '- '],
    ['docker-compose.yml', '', '['],
    ['docker-compose.yml', '', '"'],
    ['api.yaml', 'kind: Pod\nspec:\n  containers:\n', '  - {}\n'],
    ['api.yaml', '', '{{'],
    ['Dockerfile', '', 'FROM a AS b\n'],
    ['Dockerfile', 'FROM a\n', 'ENV A=$A$A\n'],
    ['Dockerfile', 'FROM a\nENV ', 'A="'],
    ['main.tf', '', 'a {'],
    ['main.tf', '', '"${'],
    ['main.tf', '', '<<A\n'],
    ['main.tf', '', 'resource "aws_s3_bucket" "a" {}\n'],
  ])('%s in harden: %j followed by many %j', (path, prefix, unit) => {
    const content = prefix + unit.repeat(Math.ceil(SIZE / unit.length));
    const started = performance.now();
    auditFiles([{ path, content }]);
    expect(performance.now() - started).toBeLessThan(LIMIT_MS);
  });

  it('does not slow down on ignore comments and patterns', () => {
    const started = performance.now();
    readSuppressions('// qrypsol-ignore a, b, c\n'.repeat(20_000))('pqc/md5', 5);
    const filter = new PathFilter(Array.from({ length: 200 }, (_, index) => `**/a*${index}*/**`));
    for (let index = 0; index < 500; index++) filter.ignoredBy(`${'a/'.repeat(30)}${index}.js`);
    expect(performance.now() - started).toBeLessThan(LIMIT_MS);
  });
});
