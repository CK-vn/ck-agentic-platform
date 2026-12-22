/**
 * GuardrailMetricsDashboard — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: hard-coded invocation, block and latency figures, a random hourly series and per-rule false-positive rates.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function GuardrailMetricsDashboard() {
  return (
    <NotConfiguredPanel
      title="Guardrail metrics"
      system="Guardrail telemetry (no source connected)"
      reason="No guardrail telemetry source is connected to this view yet, so invocation, block and latency figures are not available."
    />
  );
}
