import { dockerUser } from './docker.js';
import { jsCorsWildcard, jsLegacyTls, jsSecret, jsWeakHash } from './javascript.js';
import { nginxHeaders, nginxTls } from './nginx.js';
import { pythonLegacyTls, pythonSecret, pythonWeakHash } from './python.js';
import type { Fixer } from './types.js';

/** Every automatic fix. A fixer only proposes edits. Checking, backing up and writing happen elsewhere. */
export const FIXERS: readonly Fixer[] = [jsWeakHash, jsLegacyTls, jsCorsWildcard, jsSecret, pythonWeakHash, pythonLegacyTls, pythonSecret, nginxTls, nginxHeaders, dockerUser];
