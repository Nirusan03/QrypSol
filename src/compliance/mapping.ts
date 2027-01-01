import type { RuleId } from '../engine/rules/catalog.js';
import type { FrameworkId } from './frameworks.js';
import { transitionFor } from './nist.js';

/** Controls per framework. NIST is left out here, because its answer depends on the algorithm and on the date. */
export type RuleControls = Readonly<Record<Exclude<FrameworkId, 'nist'>, readonly string[]>>;

const controls = (soc2: string, iso27001: string, owasp: string): RuleControls => ({ soc2: soc2.split(' '), iso27001: iso27001.split(' '), owasp: owasp.split(' ') });

const SECRET = controls('CC6.1', 'A.5.17 A.8.28', 'A07');
const INJECTION = controls('CC6.6', 'A.8.28', 'A03');
const ALGORITHM = controls('CC6.1', 'A.8.24', 'A02');
/** Protects data on its way, so the criterion for data in transit applies too. */
const KEY_EXCHANGE = controls('CC6.1 CC6.7', 'A.8.24', 'A02');
const TLS = controls('CC6.6 CC6.7', 'A.8.21 A.8.24', 'A02');
const PRIVILEGE = controls('CC6.1 CC7.1', 'A.8.2 A.8.9', 'A05');

/** Typed by rule ID, so a new rule without a mapping does not compile. OWASP follows the CWE lists of the 2021 edition. */
export const RULE_CONTROLS: Record<RuleId, RuleControls> = {
  'secret/openai-key': SECRET,
  'secret/anthropic-key': SECRET,
  'secret/aws-access-key-id': SECRET,
  'secret/aws-secret-key': SECRET,
  'secret/stripe-live-key': SECRET,
  'secret/stripe-test-key': SECRET,
  'secret/github-token': SECRET,
  'secret/supabase-service-role': SECRET,
  'secret/slack-token': SECRET,
  'secret/slack-webhook': SECRET,
  'secret/generic': SECRET,
  'secret/private-key': controls('CC6.1', 'A.5.17 A.8.24', 'A02'),

  'web/dangerous-html': INJECTION,
  'web/eval': INJECTION,
  'web/command-injection': INJECTION,
  'web/cors-wildcard': controls('CC6.6', 'A.8.9 A.8.28', 'A05'),
  'web/tls-verify-disabled': controls('CC6.7', 'A.8.21 A.8.24', 'A02 A07'),

  'pqc/rsa-keygen': ALGORITHM,
  'pqc/rsa-encryption': KEY_EXCHANGE,
  'pqc/ec-keygen': ALGORITHM,
  'pqc/ecdh': KEY_EXCHANGE,
  'pqc/dh': KEY_EXCHANGE,
  'pqc/dsa': ALGORITHM,
  'pqc/eddsa': ALGORITHM,
  'pqc/classical-signature': ALGORITHM,
  'pqc/jwt-classical': ALGORITHM,
  'pqc/classical-certificate': KEY_EXCHANGE,
  'pqc/classical-library': ALGORITHM,
  'pqc/md5': ALGORITHM,
  'pqc/sha1': ALGORITHM,
  'pqc/weak-hash': ALGORITHM,
  'pqc/weak-cipher': ALGORITHM,
  'pqc/ecb-mode': ALGORITHM,
  'pqc/sslv3': TLS,
  'pqc/tls-1.0': TLS,
  'pqc/tls-1.1': TLS,
  'pqc/tls-1.2': TLS,
  'pqc/tls-weak-cipher': TLS,
  'pqc/tls-classical-kex': TLS,

  'deps/vulnerable-version': controls('CC7.1', 'A.8.8', 'A06'),
  'deps/unmaintained': controls('CC7.1', 'A.8.8', 'A06'),
  'deps/quantum-vulnerable': ALGORITHM,
  'deps/broken-algorithm': ALGORITHM,
  'deps/unpinned': controls('CC7.1', 'A.5.21', 'A06'),
  'deps/insecure-source': controls('CC6.7 CC7.1', 'A.5.21', 'A08'),

  'iac/privileged-container': PRIVILEGE,
  'iac/docker-socket': PRIVILEGE,
  'iac/container-root': PRIVILEGE,
  'iac/dangerous-capability': PRIVILEGE,
  'iac/hardcoded-secret': controls('CC6.1', 'A.5.17 A.8.9', 'A05 A07'),
  'iac/open-ingress': controls('CC6.6', 'A.8.20 A.8.22', 'A01 A05'),
  'iac/host-network': controls('CC6.6', 'A.8.9 A.8.22', 'A01 A05'),
  'iac/host-namespace': controls('CC6.1', 'A.8.2 A.8.9', 'A01 A05'),
  'iac/unencrypted-storage': controls('CC6.1', 'A.8.24', 'A02 A04'),
  'iac/public-storage': controls('CC6.1 CC6.6', 'A.8.3 A.8.9', 'A01 A05'),
  'iac/public-database': controls('CC6.6', 'A.8.3 A.8.20', 'A01 A05'),

  'agent/tool-shell': INJECTION,
  'agent/tool-sql': INJECTION,
  'agent/tool-file-write': controls('CC6.1', 'A.8.3 A.8.28', 'A01'),
  'agent/model-output-exec': INJECTION,
  'agent/prompt-injection': INJECTION,
  'agent/shared-credential': SECRET,
  'agent/insecure-transport': controls('CC6.1 CC6.7', 'A.8.3 A.8.20', 'A07'),
  'agent/broad-access': PRIVILEGE,

  'cert/quantum-vulnerable': KEY_EXCHANGE,
  'cert/weak-key': ALGORITHM,
  'cert/broken-signature': ALGORITHM,
  'cert/expired': TLS,
  'cert/expiring': TLS,
};

/** Every control a finding counts against, per framework. */
export const controlsFor = (ruleId: string, subject: string | undefined, now: Date): Record<FrameworkId, readonly string[]> => ({
  nist: transitionFor(ruleId, subject, now)?.controls ?? [],
  // Rules from a file have no mapping.
  ...(RULE_CONTROLS[ruleId as RuleId] ?? { soc2: [], iso27001: [], owasp: [] }),
});
