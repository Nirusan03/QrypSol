import { UserError } from '../engine/errors.js';
import type { Severity } from '../engine/types.js';
import type { NotifyFormat } from './payload.js';

export const WEBHOOK_VARIABLE = 'QRYPSOL_WEBHOOK_URL';
export const NOTIFY_ON = ['always', 'fail'] as const;
export type NotifyOn = (typeof NOTIFY_ON)[number];

export interface NotifyOptions {
  /** The service to notify. */
  notify?: NotifyFormat;
  webhookUrl?: string;
  /** Another way to name the service. */
  notifyFormat?: NotifyFormat;
  notifyOn?: NotifyOn;
  failOn?: Severity;
}

export interface Notification {
  url: string;
  format: NotifyFormat;
  on: NotifyOn;
}

const LOCAL = new Set(['localhost', '127.0.0.1', '[::1]']);

function detectFormat(host: string): NotifyFormat {
  const isPartOf = (...domains: string[]): boolean => domains.some((domain) => host === domain || host.endsWith(`.${domain}`));
  if (isPartOf('hooks.slack.com', 'hooks.slack-gov.com')) return 'slack';
  if (isPartOf('discord.com', 'discordapp.com')) return 'discord';
  return isPartOf('webhook.office.com', 'logic.azure.com', 'api.powerplatform.com') ? 'teams' : 'generic';
}

/**
 * Checks the settings before the scan. Undefined when no option asks for a message, so the variable alone never sends
 * anything. Errors never repeat the address, because whoever has it can post in the channel.
 */
export function resolveNotification({ notify, webhookUrl, notifyFormat, notifyOn, failOn }: NotifyOptions, env: NodeJS.ProcessEnv): Notification | undefined {
  if (notify === undefined && webhookUrl === undefined && notifyFormat === undefined && notifyOn === undefined) return undefined;
  if (notify && notifyFormat && notify !== notifyFormat) throw new UserError('--notify and --notify-format name different services. Use one of them.');
  const address = webhookUrl ?? env[WEBHOOK_VARIABLE];
  if (!address) throw new UserError(`There is no webhook address. Set the environment variable ${WEBHOOK_VARIABLE}, or pass --webhook-url.`);
  const source = webhookUrl === undefined ? WEBHOOK_VARIABLE : '--webhook-url';
  if (!URL.canParse(address)) throw new UserError(`${source} is not a valid address.`);
  const { protocol, hostname, username, password } = new URL(address);
  if (protocol !== 'https:' && !(protocol === 'http:' && LOCAL.has(hostname))) throw new UserError(`${source} must start with https://, so that nobody on the way can read the message.`);
  if (username || password) throw new UserError(`${source} must not contain a user name or password.`);
  if (notifyOn === 'fail' && !failOn) throw new UserError('--notify-on fail needs a gate. Add --fail-on, or set failOn in .qrypsolrc.json.');
  return { url: address, format: notify ?? notifyFormat ?? detectFormat(hostname), on: notifyOn ?? 'always' };
}
