import { UserError } from '../engine/errors.js';
import { VERSION } from '../version.js';

const TIMEOUT_MS = 10_000;
const MAX_WAIT_MS = 5_000;

export interface SendOptions {
  timeout?: number;
}

/** Posts a message, and tries once more when the service is busy. Errors name the host only, because the path is a password. */
export async function sendNotification(url: string, payload: object, { timeout = TIMEOUT_MS }: SendOptions = {}): Promise<void> {
  const { host } = new URL(url);
  const body = JSON.stringify(payload);
  for (let attempt = 1; ; attempt++) {
    let response: Response;
    try {
      response = await fetch(url, {
        method: 'POST',
        // The answer to a redirect would go to an address that nobody configured.
        redirect: 'manual',
        signal: AbortSignal.timeout(timeout),
        headers: { 'content-type': 'application/json', 'user-agent': `qrypsol/${VERSION}` },
        body,
      });
    } catch (error) {
      const { name, cause } = error as Error & { cause?: { code?: string } };
      if (name === 'TimeoutError') throw new UserError(`${host} did not answer within ${timeout / 1000} seconds`);
      throw new UserError(`${host} could not be reached${cause?.code ? ` (${cause.code})` : ''}`);
    }
    if (response.ok) return;
    if (response.status >= 300 && response.status < 400) throw new UserError(`${host} answered with a redirect, which QrypSol does not follow`);
    const isBusy = response.status === 429 || response.status >= 500;
    if (isBusy && attempt === 1) {
      const seconds = Number(response.headers.get('retry-after') ?? 1);
      await new Promise((resolve) => setTimeout(resolve, Math.min(MAX_WAIT_MS, Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : 1000)));
      continue;
    }
    // Slack answers with one word, such as invalid_blocks. Anything longer stays out of the output.
    const detail = (await response.text().catch(() => '')).trim();
    throw new UserError(`${host} refused the message (HTTP ${response.status}${/^[\w .-]{1,60}$/.test(detail) ? `, ${detail}` : ''})`);
  }
}
