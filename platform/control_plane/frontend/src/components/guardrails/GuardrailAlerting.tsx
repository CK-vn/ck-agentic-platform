/**
 * GuardrailAlerting — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: sample alert rules, sample active alerts and local-only rule toggles that looked saved.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function GuardrailAlerting() {
  return (
    <NotConfiguredPanel
      title="Alerting"
      system="Guardrail alert rules (no backend)"
      reason="Alert rules cannot be saved or evaluated because no alerting backend is connected. No alert is active or resolved."
    />
  );
}
