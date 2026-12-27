// Types only, so the interface never contains engine code.
import type { ProbeCheck } from '../../../../src/engine/probe.js';
import type { Finding, ScanResult, Severity } from '../../../../src/engine/types.js';

export type Scores = ScanResult['scores'];
export type { Finding, ProbeCheck, Severity };
