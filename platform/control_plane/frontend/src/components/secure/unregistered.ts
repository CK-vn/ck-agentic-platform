import type { PublicIntegration } from '../../api/llmGateway';
import type { Deployment } from '../../types';

/** Running gateway deployments that no registry entry points to. */
export function unregisteredGateways(deployments: readonly Deployment[], registered: readonly PublicIntegration[]): Deployment[] {
  const known = new Set(registered.map((i) => i.gateway_id));
  return deployments.filter((d) => d.outputs?.gateway_endpoint && d.status !== 'destroyed' && d.status !== 'destroying' && !known.has(d.deployment_id));
}
