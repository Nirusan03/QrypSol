export const AGENTS = ['claude', 'cursor', 'generic'] as const;
export type Agent = (typeof AGENTS)[number];
