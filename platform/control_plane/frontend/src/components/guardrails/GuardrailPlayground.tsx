/**
 * GuardrailPlayground — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: a client-side keyword matcher that produced block, anonymize and pass verdicts with random latency.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function GuardrailPlayground() {
  return (
    <NotConfiguredPanel
      title="Guardrail playground"
      system="Guardrail evaluation (no backend)"
      reason="No guardrail evaluation endpoint is connected, so a prompt cannot be tested here. Previously a keyword matcher with a random delay and latency produced pass/block verdicts in the browser."
    />
  );
}
