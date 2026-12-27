export interface HelpEntry {
  term: string;
  text: string;
}
export interface HelpPage {
  name: string;
  usage: string;
  about: string;
  arguments: HelpEntry[];
  options: HelpEntry[];
}
export const PAGES: { file: string; label: string; scripts: string[]; layout: string }[];
export function demos(): Promise<Record<string, string>>;
export function settle(html: string): string;
export function readCommands(): Promise<(HelpPage & { subcommands: HelpPage[] })[]>;
export function build(): Promise<Record<string, string>>;
