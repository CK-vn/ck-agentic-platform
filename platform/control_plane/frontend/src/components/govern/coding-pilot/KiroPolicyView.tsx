import type { KiroProfilePolicy } from '../../../api/codingPilot';
import { formatTime } from './codingPilotModel';

/** A vendor readback of the pilot profile. It never shows what the CLI on a device applied. */
export function KiroPolicyView({ policy }: { policy: KiroProfilePolicy }) {
  const observed = policy.state === 'observed';
  const unenforced = observed && (policy.latest_revision ?? 0) > (policy.enforcing_revision ?? 0);
  return (
    <div className="space-y-1 text-sm">
      <p>
        {observed
          ? `Vendor reports enforcing revision ${policy.enforcing_revision} in ${policy.region}.`
          : (policy.reason ?? policy.state).replaceAll('_', ' ')}
        {policy.observed_at && <span className="ml-2 text-muted-foreground">{formatTime(policy.observed_at)}</span>}
      </p>
      {unenforced && <p>Revision {policy.latest_revision} is published but not yet enforced on every associated profile.</p>}
      <p className="text-muted-foreground">Not verified on this device. Kiro model requests use Kiro's native route.</p>
    </div>
  );
}
