/**
 * UnregisteredGateways: gateway deployments that exist but are not in the integration registry.
 *
 * The CK screens work on registered gateways only. An empty registry next to running gateways is
 * therefore not "no gateway", and offering to deploy one more would be wrong. All of them are
 * listed; none is picked.
 */
import type { Deployment } from '../../types';

export default function UnregisteredGateways({ gateways }: { gateways: readonly Deployment[] }) {
  if (gateways.length === 0) return null;
  return (
    <section className="card border-amber-200 bg-amber-50/40" data-testid="unregistered-gateways">
      <h2 className="text-base font-semibold text-slate-900">
        {gateways.length === 1 ? '1 gateway deployment is not registered' : `${gateways.length} gateway deployments are not registered`}
      </h2>
      <p className="text-sm text-slate-600 mt-1">
        The screens for models, keys and usage work only with a registered gateway. An operator requests registration
        (POST /api/v1/secure/integrations/discover) and an administrator approves it. This list does not show whether a gateway can serve requests.
      </p>
      <ul className="mt-2 text-sm">
        {gateways.map((d) => (
          <li key={d.deployment_id}>{d.deployment_name} ({d.aws_region}) <span className="font-mono text-xs text-slate-500">{d.deployment_id}</span></li>
        ))}
      </ul>
    </section>
  );
}
