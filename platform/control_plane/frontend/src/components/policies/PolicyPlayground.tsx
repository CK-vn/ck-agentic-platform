/**
 * PolicyPlayground — no data source is connected, so this panel says so and renders nothing else.
 *
 * Removed: a simulated Cedar evaluator with random latency and random test-suite failures.
 * Nothing on this panel is measured or simulated. Replace with a real source via
 * `SourceState` (api/secure.ts) when one exists.
 */
import { NotConfiguredPanel } from '../secure/SourceState';

export default function PolicyPlayground() {
  return (
    <NotConfiguredPanel
      title="Policy playground"
      system="Cedar policy evaluation (no backend)"
      reason="No Cedar evaluation endpoint is connected, so requests cannot be tested against a policy here. Previously decisions and test-suite results were produced in the browser with random outcomes."
    />
  );
}
