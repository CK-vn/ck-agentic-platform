/**
 * GuardrailImportExport — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: sample guardrails offered for export and an import that reported success without writing anything.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function GuardrailImportExport() {
  return (
    <NotConfiguredPanel
      title="Import / export"
      system="Guardrail import and export (no backend)"
      reason="No import or export service is connected, so nothing can be imported, exported or downloaded from here. Guardrails remain editable under My Guardrails."
    />
  );
}
