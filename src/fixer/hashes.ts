import type { Fix } from './types.js';

const PASSWORD = /passw|passphrase|pwd/i;
const PASSWORD_NOTE =
  'This looks like a password hash. Every stored hash stops matching, and SHA-256 is still too fast for passwords. Prefer scrypt or Argon2id, and move users over at their next login.';

/** WebSocket handshakes, HTTP digest and APOP logins, Content-MD5, UUID versions 3 and 5, webhooks signed with SHA-1, BitTorrent. */
const STANDARD = /258EAFA5-E914|Sec-WebSocket|\bqop\b|\bapop\b|Content-MD5|\buuid_?v?[35]\b|X-Hub-Signature(?!-256)|\binfo_?hash\b/i;
const STANDARD_NOTE =
  'This file seems to implement a standard that asks for the old hash, such as WebSocket or Content-MD5. Another hash would break it. In that case keep the line, and add a qrypsol-ignore comment.';

/**
 * SHA-256 gives other values, so a hash that something else relies on is for a person to judge.
 * The file is searched once. The result then judges each hash by the code around it.
 */
export function hashJudge(content: string): (place: string) => Pick<Fix, 'tier' | 'note'> {
  if (STANDARD.test(content)) return () => ({ tier: 'review-required', note: STANDARD_NOTE });
  return (place) => (PASSWORD.test(place) ? { tier: 'review-required', note: PASSWORD_NOTE } : { tier: 'safe' });
}
