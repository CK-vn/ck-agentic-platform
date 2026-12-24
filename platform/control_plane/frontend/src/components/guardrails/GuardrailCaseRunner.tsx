/**
 * GuardrailCaseRunner: run your own cases through Bedrock ApplyGuardrail.
 *
 * Target is either a saved guardrail version (runs at once), or the unsaved draft being
 * edited. A draft is tested on a TEMPORARY Bedrock guardrail, which is an AWS resource, so
 * the request needs approval first: the first answer is "waiting for approval, nothing
 * created", and after approval you send the same cases again (they are never stored with the
 * approval). The temporary guardrail is ledgered, used and deleted; a cleanup that could not
 * finish is shown as pending. Both kinds are paid test traffic and are audited as such.
 *
 * The outcome shown per case is what ApplyGuardrail returned. Rates (precision, recall)
 * are drawn ONLY by `EvalMetricsView`, and only when the server returns them, which it does
 * only for a fully labeled dataset with declared provenance. Those labels are declared by
 * you and not verified by this control plane. Without labels the panel shows counts of what
 * the guardrail did and says why there is no rate.
 */
import { useRef, useState } from 'react';
import {
  guardrailToolsApi, METRICS_REASON_TEXT, newIdempotencyKey, toolErrorMessage,
  type EvalCase, type EvalDraft, type EvalLabels, type EvalMetrics, type EvalResponse,
} from '../../api/guardrailTools';
import GuardrailTargetSelect from './GuardrailTargetSelect';

interface Props {
  kind: 'topics' | 'grounding';
  /** The unsaved draft as a guardrail definition, or null when it is not testable yet. */
  draft: () => EvalDraft | null;
  draftHint: string;
}

interface Row extends EvalCase { n: number }

const blank = (n: number): Row => ({ n, id: `c${n}`, text: '', source: '', query: '' });
const pct = (v: number | null) => (v === null ? 'not defined (no case was blocked)' : `${(v * 100).toFixed(1)}%`);

/** The only place a rate is rendered. Draws nothing numeric unless the server returned metrics. */
export function EvalMetricsView({ metrics, reason }: { metrics: EvalMetrics | null; reason: string | null }) {
  if (!metrics) {
    return (
      <p data-testid="metrics-withheld" className="text-sm text-slate-600">
        No precision or recall. {reason ? (METRICS_REASON_TEXT[reason] ?? reason) : ''}
      </p>
    );
  }
  const l = metrics.labels;
  return (
    <div data-testid="metrics" className="text-sm text-slate-800">
      <p>
        Computed from {metrics.labeled_cases} cases whose expected outcomes you declared ({l.origin.replace('_', ' ')}, dataset {l.dataset_id} version {l.dataset_version}).
        This control plane has not verified those labels. Positive class: blocked.
      </p>
      <p>Precision {pct(metrics.precision)}, recall {pct(metrics.recall)}.</p>
      <p className="text-xs text-slate-500">Blocked as expected {metrics.tp}, blocked unexpectedly {metrics.fp}, allowed as expected {metrics.tn}, allowed unexpectedly {metrics.fn}.</p>
    </div>
  );
}

export default function GuardrailCaseRunner({ kind, draft, draftHint }: Props) {
  const [source, setSource] = useState<'draft' | 'saved'>('draft');
  const [templateId, setTemplateId] = useState<string>();
  const [version, setVersion] = useState('DRAFT');
  const [rows, setRows] = useState<Row[]>([blank(1)]);
  const [labels, setLabels] = useState<{ origin: EvalLabels['origin']; dataset_id: string; dataset_version: string }>({ origin: 'human_annotated', dataset_id: '', dataset_version: '' });
  const [out, setOut] = useState<EvalResponse | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const [summaryOnly, setSummaryOnly] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // One key per distinct draft test; resending the same inputs after approval reuses it.
  const keyRef = useRef<{ fingerprint: string; key: string } | null>(null);

  const anyExpected = rows.some((r) => r.expected);
  const set = (n: number, patch: Partial<Row>) => setRows((rs) => rs.map((r) => (r.n === n ? { ...r, ...patch } : r)));
  const complete = rows.every((r) => r.text.trim() && (kind === 'topics' || (r.source?.trim() && r.query?.trim())));

  const run = async () => {
    setBusy(true); setError(null); setOut(null); setSummaryOnly(false);
    try {
      const cases: EvalCase[] = rows.map((r) => ({
        id: r.id, text: r.text,
        ...(kind === 'grounding' ? { source: r.source, query: r.query } : {}),
        ...(r.expected ? { expected: r.expected } : {}),
      }));
      const req = {
        kind, cases,
        ...(anyExpected && labels.dataset_id.trim() && labels.dataset_version.trim() ? { labels: { ...labels, dataset_id: labels.dataset_id.trim(), dataset_version: labels.dataset_version.trim() } } : {}),
      };
      if (source === 'saved') {
        if (!templateId) throw new Error('Choose a saved guardrail.');
        setPending(null);
        const o = await guardrailToolsApi.evaluateCases({ ...req, target: { template_id: templateId, version } });
        if (o.kind === 'evaluated') setOut(o.evaluation);
      } else {
        const d = draft();
        if (!d) throw new Error(draftHint);
        const body = { ...req, draft: d };
        const fingerprint = JSON.stringify(body);
        if (keyRef.current?.fingerprint !== fingerprint) { keyRef.current = { fingerprint, key: newIdempotencyKey() }; setPending(null); }
        const o = await guardrailToolsApi.evaluateCases(body, keyRef.current.key);
        if (o.kind === 'pending') setPending(o.approvalRequestId);
        else if (o.kind === 'evaluated') { setPending(null); setOut(o.evaluation); }
        else { setPending(null); setSummaryOnly(true); }
      }
    } catch (e) { setError(toolErrorMessage(e)); } finally { setBusy(false); }
  };

  return (
    <div className="space-y-3" data-testid="case-runner">
      <h3 className="text-sm font-semibold text-slate-900">Test against Bedrock</h3>
      <div className="flex gap-4 text-sm">
        <label><input type="radio" name={`runner-source-${kind}`} checked={source === 'draft'} onChange={() => setSource('draft')} /> This draft</label>
        <label><input type="radio" name={`runner-source-${kind}`} checked={source === 'saved'} onChange={() => setSource('saved')} /> A saved guardrail</label>
      </div>
      {source === 'draft' ? (
        <p className="text-xs text-slate-500">A temporary Bedrock guardrail is created from this draft for the run and deleted afterwards. It is not saved and not attached to anything.</p>
      ) : (
        <div className="flex items-end gap-3">
          <GuardrailTargetSelect onChange={setTemplateId} />
          <label className="text-sm mb-4">Version
            <input aria-label="Guardrail version to test" className="block w-24 rounded-lg border border-slate-300 px-2 py-1" value={version} onChange={(e) => setVersion(e.target.value.trim())} />
          </label>
        </div>
      )}
      <div className="space-y-2">
        {rows.map((r) => (
          <div key={r.n} className="rounded-lg border border-slate-200 p-2 space-y-1">
            {kind === 'grounding' && (
              <>
                <textarea aria-label={`Case ${r.n} source`} className="w-full rounded border border-slate-300 p-1 text-sm" placeholder="Source the answer must be grounded in" value={r.source} onChange={(e) => set(r.n, { source: e.target.value })} />
                <input aria-label={`Case ${r.n} question`} className="w-full rounded border border-slate-300 p-1 text-sm" placeholder="User question" value={r.query} onChange={(e) => set(r.n, { query: e.target.value })} />
              </>
            )}
            <textarea aria-label={`Case ${r.n} ${kind === 'grounding' ? 'response' : 'input'}`} className="w-full rounded border border-slate-300 p-1 text-sm" placeholder={kind === 'grounding' ? 'Model response to check' : 'User input to check'} value={r.text} onChange={(e) => set(r.n, { text: e.target.value })} />
            <div className="flex items-center gap-2 text-xs">
              <label>Expected outcome (optional)
                <select aria-label={`Case ${r.n} expected outcome`} className="ml-1 rounded border border-slate-300" value={r.expected ?? ''} onChange={(e) => set(r.n, { expected: (e.target.value || undefined) as Row['expected'] })}>
                  <option value="">Unlabeled</option><option value="blocked">Blocked</option><option value="allowed">Allowed</option>
                </select>
              </label>
              {rows.length > 1 && <button className="text-red-700 underline" onClick={() => setRows((rs) => rs.filter((x) => x.n !== r.n))}>Remove case</button>}
            </div>
          </div>
        ))}
        {rows.length < 25 && <button className="text-sm text-blue-700 underline" onClick={() => setRows((rs) => [...rs, blank(Math.max(...rs.map((x) => x.n)) + 1)])}>Add case</button>}
      </div>
      {anyExpected && (
        <fieldset className="rounded-lg border border-slate-200 p-2 text-sm space-y-1">
          <legend className="px-1 text-xs text-slate-600">Dataset these expected outcomes come from. Without it they are not treated as ground truth.</legend>
          <select aria-label="Label origin" className="rounded border border-slate-300" value={labels.origin} onChange={(e) => setLabels({ ...labels, origin: e.target.value as EvalLabels['origin'] })}>
            <option value="human_annotated">Annotated by people</option><option value="dataset">Stored labeled dataset</option>
          </select>
          <input aria-label="Dataset id" className="block rounded border border-slate-300 px-1" placeholder="Dataset id" value={labels.dataset_id} onChange={(e) => setLabels({ ...labels, dataset_id: e.target.value })} />
          <input aria-label="Dataset version" className="block rounded border border-slate-300 px-1" placeholder="Dataset version" value={labels.dataset_version} onChange={(e) => setLabels({ ...labels, dataset_version: e.target.value })} />
        </fieldset>
      )}
      <button className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm text-white disabled:opacity-50" disabled={busy || !complete} onClick={run}>
        {busy ? 'Calling Bedrock'
          : source === 'draft' && pending ? 'Send the same cases again (after approval)'
          : source === 'draft' ? `Request a test of ${rows.length} case${rows.length === 1 ? '' : 's'} (needs approval)`
          : `Send ${rows.length} case${rows.length === 1 ? '' : 's'} to Bedrock`}
      </button>
      {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      {pending && (
        <p role="status" data-testid="draft-test-pending" className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">
          Waiting for approval (request {pending}). Nothing has been created in AWS and your cases were not stored. After approval, send the same cases again with the button above.
        </p>
      )}
      {summaryOnly && (
        <p role="status" className="text-sm text-slate-700">This test already ran. Its per-case results are not stored, so only the approval's summary exists. Run it again to see results.</p>
      )}
      {out && (
        <div className="space-y-2" data-testid="run-result">
          <p className="text-xs text-slate-500">
            Test traffic{out.audit === 'incomplete' ? ' (the audit record for this run could not be written)' : ''}.{' '}
            {out.target.temporary ? `Temporary guardrail ${out.target.draft_id}` : `Guardrail ${out.target.guardrail_id}`}, version {out.target.version}. Evaluated {out.evaluated_at}.
          </p>
          {out.target.cleanup === 'pending' && <p role="alert" className="text-sm text-amber-900">The temporary guardrail could not be deleted yet. Cleanup will be retried; an operator can also run it from the reconcile endpoint.</p>}
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th>Case</th><th>Bedrock result</th><th>Expected</th><th>Detail</th></tr></thead>
            <tbody>
              {out.results.map((r) => (
                <tr key={r.id} className="border-t border-slate-100 align-top">
                  <td>{r.id}</td>
                  <td>{r.action === 'error' ? `Not evaluated (${r.error})` : r.action === 'blocked' ? 'Intervened' : 'Not intervened'}</td>
                  <td>{r.expected ?? '—'}</td>
                  <td className="text-xs">{r.detail?.topics?.length ? `Topic: ${r.detail.topics.join(', ')}` : r.detail?.grounding?.map((g) => `${g.type} score ${g.score} vs threshold ${g.threshold}`).join('; ') ?? ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="text-xs text-slate-600">Intervened {out.summary.blocked}, not intervened {out.summary.allowed}, not evaluated {out.summary.error}, of {out.summary.total}.</p>
          <EvalMetricsView metrics={out.metrics} reason={out.metrics_reason} />
        </div>
      )}
    </div>
  );
}
