/**
 * GuardrailRealtimeFeed — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: a timer that generated random intervention events in the browser.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function GuardrailRealtimeFeed() {
  return (
    <NotConfiguredPanel
      title="Event feed"
      system="Guardrail intervention events (no source connected)"
      reason="No guardrail event stream is connected, so no interventions can be listed. Events were previously generated in the browser on a timer."
    />
  );
}
