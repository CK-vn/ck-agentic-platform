/**
 * GuardrailAuditTrail — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: sample audit entries and sample pending approvals with local-only approve and reject buttons.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function GuardrailAuditTrail() {
  return (
    <NotConfiguredPanel
      title="Guardrail audit trail"
      system="Guardrail change audit log (no source connected)"
      reason="No guardrail audit source is connected here, so no change history or approvals are shown. Platform-wide audit lives under Govern > Audit."
    />
  );
}
