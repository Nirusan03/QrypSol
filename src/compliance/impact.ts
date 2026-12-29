import type { RuleId } from '../engine/rules/catalog.js';
import type { Finding } from '../engine/types.js';
import { transitionFor } from './nist.js';

// What a finding means for the business, for readers who do not write code.

const AI_KEY = 'Others can use the AI account at your cost, and may see data that was sent to it. The bill can grow large before anyone notices.';
const SOURCE = 'An attacker can read private source code, and may be able to change what you ship to customers.';
const FORGED = 'Once a large quantum computer exists, anyone can forge this signature and pass as you. Systems that check it have to change before you can, so the lead time is long.';
const RECORDED = 'Data sent today can be recorded and read years later. This matters most for contracts, health data and anything else that must stay secret for a long time.';
const LISTEN = 'Someone on the same network can read or change data on its way, including passwords and session cookies.';
const TAMPER = 'An attacker can create a second file or message with the same checksum, so a check no longer proves that nothing was changed.';
const TAKEOVER = 'If one container is broken into, the attacker can take over the whole server and every other service on it.';
const RUN_CODE = 'An attacker can run programs on your servers, which usually ends with a full data breach.';

const IMPACT: Record<RuleId, string> = {
  'secret/openai-key': AI_KEY,
  'secret/anthropic-key': AI_KEY,
  'secret/aws-access-key-id': 'This names an account key of your cloud. Together with its secret, it opens your servers, storage and backups.',
  'secret/aws-secret-key': 'Whoever has it can use your cloud account: copy databases, delete backups, or run servers at your cost.',
  'secret/stripe-live-key': 'Whoever has it can read customer and payment data, and create refunds and charges in your name.',
  'secret/stripe-test-key': 'It reaches test data only. It still shows how payments are set up, and that keys end up in the code.',
  'secret/github-token': SOURCE,
  'secret/supabase-service-role': 'It skips every access rule of the database. Whoever has it can read, change and delete all customer data.',
  'secret/slack-token': 'An attacker can read internal messages and files, and write to employees as a trusted sender.',
  'secret/slack-webhook': 'Anyone can post in your channel. Messages that look internal are a common start of fraud.',
  'secret/generic': 'Whoever reads the code can use this password or key, and nobody will notice, because it looks like normal use.',
  'secret/private-key': 'Whoever has it can pass as your server or company, sign in your name, and decrypt what was meant for you.',

  'web/dangerous-html': 'An attacker can take over the accounts of your users by placing a script in a page they trust.',
  'web/eval': RUN_CODE,
  'web/command-injection': RUN_CODE,
  'web/cors-wildcard': 'Any website can read answers of this service in the browser of your users.',
  'web/tls-verify-disabled': LISTEN,

  'pqc/rsa-keygen': RECORDED,
  'pqc/rsa-encryption': RECORDED,
  'pqc/ec-keygen': RECORDED,
  'pqc/ecdh': RECORDED,
  'pqc/dh': RECORDED,
  'pqc/dsa': 'NIST no longer allows new DSA signatures, so audits and customers can reject what you sign with it.',
  'pqc/eddsa': FORGED,
  'pqc/classical-signature': FORGED,
  'pqc/jwt-classical': 'Once a large quantum computer exists, anyone can create login tokens for any user. Every service that checks tokens has to change.',
  'pqc/classical-certificate': FORGED,
  'pqc/classical-library': 'The package offers no way out of cryptography that ends in 2035, so code that uses it has to be moved to another one.',
  'pqc/md5': TAMPER,
  'pqc/sha1': TAMPER,
  'pqc/weak-hash': TAMPER,
  'pqc/weak-cipher': 'Data that looks encrypted can be read with modest effort. After a leak, it counts as unprotected in most privacy laws.',
  'pqc/ecb-mode': 'Equal pieces of data look equal after encryption, so patterns in customer data stay visible.',
  'pqc/sslv3': LISTEN,
  'pqc/tls-1.0': `${LISTEN} Payment and security audits fail on this version.`,
  'pqc/tls-1.1': `${LISTEN} Payment and security audits fail on this version.`,
  'pqc/tls-1.2': RECORDED,
  'pqc/tls-weak-cipher': LISTEN,
  'pqc/tls-classical-kex': RECORDED,

  'deps/vulnerable-version': 'The way to attack this version is public, so tools find and use it without effort.',
  'deps/unmaintained': 'Nobody repairs new security problems in this package. Each one stays open until you replace it.',
  'deps/quantum-vulnerable': FORGED,
  'deps/broken-algorithm': 'The package exists for an algorithm that no longer protects anything.',
  'deps/unpinned': 'Two installations can get different code, and a hijacked release reaches you without review.',
  'deps/insecure-source': 'Someone on the network can swap the package for their own code while you download it.',

  'iac/privileged-container': TAKEOVER,
  'iac/docker-socket': TAKEOVER,
  'iac/hardcoded-secret': 'Everyone with access to the deployment files has this password, and it cannot be changed without a new deployment.',
  'iac/open-ingress': 'Anyone on the internet can reach this port and try passwords or known attacks, day and night.',
  'iac/container-root': 'A break-in starts with full rights inside the container, which makes the next step to the server much easier.',
  'iac/host-network': TAKEOVER,
  'iac/host-namespace': TAKEOVER,
  'iac/dangerous-capability': TAKEOVER,
  'iac/unencrypted-storage': 'A copied disk or backup can be read directly. After a leak, you have to report it as unprotected data.',
  'iac/public-storage': 'Anyone can read these files. Open storage is one of the most common causes of large data leaks.',
  'iac/public-database': 'Anyone can reach the database and try to log in, so one weak password exposes all customer data.',

  'agent/tool-shell': 'A sentence hidden in a web page or an issue can make an AI agent run commands on a company computer.',
  'agent/tool-sql': 'An AI agent can be talked into reading or deleting data that it should never touch.',
  'agent/tool-file-write': 'An AI agent can be talked into changing files anywhere on the computer, including login and start-up files.',
  'agent/model-output-exec': 'Text written by a model runs as a program. Whoever can influence the text controls the program.',
  'agent/prompt-injection': 'Users or web pages can overwrite the rules that the company gave its AI agent.',
  'agent/shared-credential': 'One tricked agent reaches everything the shared key can reach, and nobody can tell which agent it was.',
  'agent/insecure-transport': 'Strangers in the same network can use the tools of the AI agent without a password.',
  'agent/broad-access': 'A single hidden instruction gives an attacker the same power over the computer as its owner.',

  'cert/quantum-vulnerable': 'Certificates and keys of this kind lose their protection once large quantum computers exist, and NIST has set dates for replacing them.',
  'cert/weak-key': 'The key can be broken with computers of today. An attacker can pose as the company.',
  'cert/broken-signature': 'An attacker may be able to make a second certificate that looks just as valid.',
  'cert/expired': 'Customers see a security warning instead of the service, or connections between systems stop.',
  'cert/expiring': 'The service stops for everyone in less than a month if nobody renews the certificate.',
};

const SHORT_KEY = 'A key this short can be broken with computers of today, by an attacker with enough money. They can then pass as you, or read what was encrypted with it.';

export const businessImpact = ({ ruleId, subject }: Pick<Finding, 'ruleId' | 'subject'>, now: Date): string =>
  ruleId.startsWith('pqc/rsa') && transitionFor(ruleId, subject, now)?.status === 'disallowed' && now.getUTCFullYear() < 2036 ? SHORT_KEY : (IMPACT[ruleId as RuleId] ?? 'The code breaks a rule that your team has set for itself.');
