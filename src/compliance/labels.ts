import type { Finding } from '../engine/types.js';
import { FRAMEWORKS } from './frameworks.js';
import { controlsFor } from './mapping.js';
import { describeTargets, describeTransition, transitionFor } from './nist.js';
import type { Posture } from './posture.js';

/** The controls a finding counts against, such as `SOC 2 CC6.1`, and the NIST dates of its algorithm. */
export function controlLabels({ ruleId, subject }: Finding, { frameworks }: Posture, now: Date): string[] {
  const controls = controlsFor(ruleId, subject, now);
  const transition = transitionFor(ruleId, subject, now);
  return frameworks.flatMap(({ id }) => {
    if (id === 'nist') return transition ? [`${transition.document}: ${describeTransition(transition).toLowerCase()}, move to ${describeTargets(transition).join(' or ')}`] : [];
    return controls[id].length > 0 ? [`${FRAMEWORKS[id].name} ${controls[id].join(', ')}`] : [];
  });
}
