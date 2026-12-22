/**
 * GuardrailComparison — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: sample guardrail definitions used as the comparison fallback.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function GuardrailComparison() {
  return (
    <NotConfiguredPanel
      title="Compare guardrails"
      system="Guardrail comparison (no source connected)"
      reason="Comparison needs versioned guardrail definitions from a connected source, which are not available yet."
    />
  );
}
