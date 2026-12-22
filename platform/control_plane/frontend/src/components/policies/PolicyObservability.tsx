/**
 * PolicyObservability — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: hard-coded evaluation totals, random hourly series, a sample enforcement feed and sample alerts.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function PolicyObservability() {
  return (
    <NotConfiguredPanel
      title="Policy observability"
      system="Cedar policy decision telemetry (no source connected)"
      reason="No policy decision telemetry source is connected, so evaluation counts, allow/deny rates, latency and alerts are not available. Real policy events appear under Audit Trail."
    />
  );
}
