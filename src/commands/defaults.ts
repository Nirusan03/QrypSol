// Small on purpose: the command line reads these before it knows which command runs.

/** Commits that `qrypsol history` reads without --max-commits. */
export const DEFAULT_COMMITS = 500;

/** Milliseconds that `qrypsol bench` spends on each operation. */
export const DEFAULT_DURATION = 250;

/** Kinds of new keys for `qrypsol attest`. */
export const NEW_KEYS = ['ed25519', 'ml-dsa-65'] as const;
export type NewKeyType = (typeof NEW_KEYS)[number];
