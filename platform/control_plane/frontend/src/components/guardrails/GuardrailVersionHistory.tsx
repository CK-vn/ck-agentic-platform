/**
 * GuardrailVersionHistory — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: sample versions for a guardrail id that does not exist.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function GuardrailVersionHistory() {
  return (
    <NotConfiguredPanel
      title="Version history"
      system="Guardrail version store (no source connected)"
      reason="No guardrail version history is connected, so no versions, authors or diffs are available."
    />
  );
}
