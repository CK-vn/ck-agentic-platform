/**
 * GuardrailComplianceReports — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: sample generated reports, a timer that marked reports ready and a placeholder download link.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function GuardrailComplianceReports() {
  return (
    <NotConfiguredPanel
      title="Compliance reports"
      system="Compliance report generator (no backend)"
      reason="No report generator is connected, so no report can be generated or downloaded. Previously a timer marked reports ready with a placeholder download link."
    />
  );
}
