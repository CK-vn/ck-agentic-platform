/**
 * GuardrailTestSuite: durable validation and evaluation runs on a saved guardrail version (Secure T09).
 *
 * Replaces the earlier "no runner is connected" panel. A run is a stored job executed by a
 * worker; the page reads its state and per-case results back from the server, so a refresh keeps
 * them. Nothing on this panel is simulated: a rate appears only when the server returns it for a
 * complete run with declared labels, and an unavailable read is shown as unavailable.
 *
 * One-off tests of an unsaved draft stay in the guardrail builder (they create a temporary AWS
 * resource and are approval-gated, so they are not queued jobs).
 */
import ValidationRunPanel from './ValidationRunPanel';

export default function GuardrailTestSuite() {
  return (
    <div className="space-y-4" data-testid="guardrail-test-suite">
      <div>
        <h2 className="text-lg font-semibold text-slate-900">Validation</h2>
        <p className="text-sm text-slate-500 mt-1">
          Send a corpus through a saved guardrail version as a stored run. Pick what the corpus is: an offline labeled test, a live traffic sample or a model-judge evaluation. They support different claims.
        </p>
      </div>
      <ValidationRunPanel caseKind="content" />
    </div>
  );
}
