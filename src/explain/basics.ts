/** Things to know before the findings make sense. Shown next to the topics. */
export interface Basic {
  id: string;
  title: string;
  /** Short paragraphs. */
  text: readonly string[];
}

export const BASICS: readonly Basic[] = [
  {
    id: 'where-to-start',
    title: 'Where to start with a long list',
    text: [
      'Do not start at the top and work down one by one. Start with leaked keys: replace every real key at its provider, because it works for anyone right now.',
      'Next, take what is broken today, such as old TLS versions, eval and open ports. After that come the old hashes and ciphers.',
      'Quantum findings come last, and they are a plan, not an emergency. Begin with key agreement and put all cryptography behind one file of your own.',
      'To stop new problems while you work on the old ones, run qrypsol baseline create once. From then on, a scan with this baseline only fails on new findings.',
    ],
  },
  {
    id: 'quantum',
    title: 'What a quantum computer changes',
    text: [
      'Some cryptography is safe because of a sum that is easy in one direction and practically impossible in the other. Multiplying two huge primes is easy. Finding them again takes longer than the universe has existed.',
      'A quantum computer works differently and can solve exactly these sums. RSA, elliptic curves and Diffie-Hellman all depend on them, so a large enough machine breaks all three. Longer keys do not help.',
      'No such machine exists today, and nobody knows the year. But data can be recorded now and opened later, and changing cryptography in real systems takes years. That is why the work starts before the machine exists.',
      'Not everything breaks. AES-256, SHA-256 and good password hashes stay safe.',
    ],
  },
  {
    id: 'deadlines',
    title: 'What the years 2030 and 2035 mean',
    text: [
      'NIST is the US standards body whose rules most of the industry follows. Its report IR 8547 says when old public-key cryptography ends.',
      'Deprecated after 2030 means: you may still use it, but you have to know the risk, and new systems should not. Disallowed after 2035 means: it may no longer protect anything.',
      'The dates apply to RSA, elliptic curves and Diffie-Hellman at every key size.',
    ],
  },
  {
    id: 'new-algorithms',
    title: 'The new names: ML-KEM, ML-DSA and SLH-DSA',
    text: [
      'ML-KEM (FIPS 203) agrees on a secret key between two sides. It replaces ECDH, X25519 and RSA encryption.',
      'ML-DSA (FIPS 204) signs. It replaces RSA signatures, ECDSA and Ed25519. SLH-DSA (FIPS 205) also signs. It is slower and has larger signatures, but rests on different mathematics, so it suits keys that live for decades.',
      'X25519MLKEM768 is a hybrid: the old and the new method together. It stays safe as long as one of the two holds, and modern browsers already use it.',
      'The numbers, such as 768 or 65, are the strength. ML-KEM-768 and ML-DSA-65 are the usual choice.',
    ],
  },
  {
    id: 'hash-encrypt-sign',
    title: 'Hashing, encrypting and signing are three different things',
    text: [
      'A hash is a fingerprint. It goes one way: from the fingerprint you cannot get the data back. Use it to notice changes.',
      'Encryption is a locked box. Whoever has the key can open it again. Use it to keep something secret.',
      'A signature is a seal. Everyone can read the data, and everyone can check who sealed it. Use it to prove where something comes from.',
      'Passwords need a special, slow hash such as Argon2id or scrypt, so that guessing takes too long.',
    ],
  },
  {
    id: 'grades',
    title: 'How the grades are calculated',
    text: [
      'There are two grades. Security hygiene is about problems that an attacker can use today. Quantum readiness is about cryptography: what is broken already, and what has an end date.',
      'Both start at 100, and each kind of problem takes points away. The same problem in ten places costs more than in one, but not ten times as much.',
      'An open problem also limits the best possible score: 59 with a critical finding, 79 with a high one, 92 with a medium one and 98 with a low one. So one critical finding always means an F.',
      'A starts at 90, B at 80, C at 70 and D at 60. Everything below is an F.',
    ],
  },
  {
    id: 'severity',
    title: 'What critical, high, medium and low mean',
    text: [
      'Critical: someone can use this now, without anything else going wrong first. Stop and fix it.',
      'High: a serious weakness that needs one more step, or cryptography that no longer protects much. Fix it this week.',
      'Medium: a weakness in some situations, or an algorithm with an end date. Plan it.',
      'Low: good to know. Fix it when you work on that file anyway.',
    ],
  },
  {
    id: 'cbom',
    title: 'What the CBOM file is for',
    text: [
      'CBOM stands for cryptographic bill of materials. It is a list of all cryptography in your project: which algorithm, which key size, and where.',
      'It works like the list of ingredients on food. When a new problem with one algorithm appears, you look it up instead of searching all your code.',
      'Large customers and public authorities have started to ask for it. The file follows the CycloneDX standard, so other tools can read it.',
    ],
  },
  {
    id: 'false-alarm',
    title: 'When a finding is wrong',
    text: [
      'QrypSol reads code but does not run it. Sometimes it warns about something that is fine, such as a made-up key in a test.',
      'Write a comment on the line above with qrypsol-ignore, the rule and the reason. For example: // qrypsol-ignore pqc/md5 only a cache key',
      'To leave out whole folders, list them in a file named .qrypsolignore. To turn off a rule everywhere, add it to disabledRuleIds in .qrypsolrc.json.',
      'Do not silence a finding just because the fix takes time. Use a baseline for that, so it stays visible.',
    ],
  },
  {
    id: 'privacy',
    title: 'What happens to your code',
    text: [
      'QrypSol reads your files on this computer and writes its reports to this computer. It needs no account and sends no statistics.',
      'Keys it finds are blacked out in every report, so a report does not become a second leak.',
      'Two things use the network, and only when you ask for them: qrypsol probe connects to the server you name, and --ai-fix sends short, redacted pieces of code to the AI provider whose key you set.',
    ],
  },
];
