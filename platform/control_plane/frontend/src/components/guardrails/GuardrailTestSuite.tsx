/**
 * GuardrailTestSuite — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: sample suites and runs, and a 2-second timer that reported run results.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function GuardrailTestSuite() {
  return (
    <NotConfiguredPanel
      title="Validation"
      system="Guardrail validation runner (no backend)"
      reason="No validation runner is connected, so no test suite can run and no pass rate exists. Measured guardrail probing, where available, is reported under Govern."
    />
  );
}
