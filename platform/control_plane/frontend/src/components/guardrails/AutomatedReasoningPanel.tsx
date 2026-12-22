/**
 * AutomatedReasoningPanel — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: locally created reasoning policies and findings that were never sent anywhere.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function AutomatedReasoningPanel() {
  return (
    <NotConfiguredPanel
      title="Automated reasoning"
      system="Automated Reasoning policies (no backend)"
      reason="Automated Reasoning policy management is not connected, so policies cannot be created or validated from here."
    />
  );
}
