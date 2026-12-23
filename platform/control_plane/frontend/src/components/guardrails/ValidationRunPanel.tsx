/**
 * ValidationRunPanel: stored validation and evaluation runs on a SAVED guardrail version (Secure T09).
 *
 * Submitting creates an immutable dataset version and a queued job; the page then reads the job
 * back from the server. Refreshing the browser shows the same run (the run id is kept in the URL
 * and your last runs are listed from the store), because nothing here is held in component state
 * that matters. Every number comes from `GET /secure/validation-runs/{id}`:
 *
 *   - a rate appears only when the server returns metrics, which it does only for a complete run
 *     whose labels you declared (offline labeled) or for a model-judge agreement count;
 *   - tokens and cost are shown as unavailable with the server's reason, never estimated;
 *   - a failed read is an "unavailable" banner, not an empty list.
 *
 * Runs are test traffic. A DRAFT version is allowed because the traffic is marked as a test.
 *
 * Two modes, never mixed. Guardrail-only: ApplyGuardrail per case, no model, no key. Gateway (opt-in): a real request per case
 * through the integration's gateway with YOUR scoped key; the key is sent once to be stored as a write-only reference, cleared from
 * this page at once, and a run carries only the reference. Either way a run needs approval: the first answer may be "waiting for
 * approval, nothing queued", and you then send the same request again.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import {
  isFinal, jobErrorMessage, KIND_TEXT, METRICS_REASON_TEXT, MODE_TEXT, newIdempotencyKey, pct, secureJobsApi, STATE_TEXT,
  type CaseKind, type DatasetCaseInput, type EvaluationKind, type Expected, type Job, type LabelOrigin, type RunDetail, type RunListRow, type RunMode,
} from '../../api/secureJobs';
import type { SourceResult } from '../../api/secure';
import SourceState from '../secure/SourceState';
import GuardrailTargetSelect from './GuardrailTargetSelect';

const RUN_PARAM = 'run';
const POLL_MS = 5000;

function readRun(): string | undefined {
  if (typeof window === 'undefined') return undefined;
  return new URLSearchParams(window.location.search).get(RUN_PARAM) ?? undefined;
}

function writeRun(id: string | undefined) {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  if (id) url.searchParams.set(RUN_PARAM, id); else url.searchParams.delete(RUN_PARAM);
  window.history.replaceState(window.history.state, '', url);
}

interface Row extends DatasetCaseInput { n: number }
const blank = (n: number): Row => ({ n, id: `c${n}`, text: '', source: '', query: '' });

/** The only place a metric is rendered. Draws nothing numeric unless the server returned it. */
export function RunMetrics({ job }: { job: Job }) {
  const s = job.summary;
  if (!s) return null;
  const m = s.metrics;
  if (!m) {
    return (
      <p data-testid="run-metrics-withheld" className="text-sm text-slate-600">
        {s.metrics_reason ? (METRICS_REASON_TEXT[s.metrics_reason] ?? s.metrics_reason) : 'No rate is available.'}
      </p>
    );
  }
  if (m.kind === 'agreement_with_model_judge') {
    return (
      <div data-testid="run-metrics" className="text-sm text-slate-800">
        <p>Agreement with the model judge: {pct(m.agreement)} ({m.agree} of {m.cases} cases).</p>
        <p className="text-xs text-slate-500">{m.note}</p>
      </div>
    );
  }
  return (
    <div data-testid="run-metrics" className="text-sm text-slate-800">
      <p>
        Computed from {m.labeled_cases} cases whose expected outcomes were declared ({m.labels.origin.replace('_', ' ')}, dataset {m.labels.dataset_id} version {m.labels.dataset_version}).
        Those labels are not verified by this control plane. Positive class: blocked.
      </p>
      <p>Precision {pct(m.precision)}, recall {pct(m.recall)}, false-positive rate {pct(m.false_positive_rate)}.</p>
      <p className="text-xs text-slate-500">Blocked as expected {m.tp}, blocked unexpectedly {m.fp}, not blocked but expected blocked {m.fn}, not blocked as expected {m.tn}.</p>
    </div>
  );
}

export function RunView({ result, onChanged }: { result: SourceResult<RunDetail>; onChanged: (j: Job) => void }) {
  const [error, setError] = useState<string | null>(null);
  const d = result.data;
  if (!d) return null;
  const { job } = d;
  const act = async (fn: (id: string) => Promise<Job>) => {
    setError(null);
    try { onChanged(await fn(job.id)); } catch (e) { setError(jobErrorMessage(e)); }
  };
  const s = job.summary;
  return (
    <div className="space-y-2" data-testid="run-detail">
      {job.approval_request_id && <p className="text-xs text-slate-600">Approved under request {job.approval_request_id}.</p>}
      <p role="status" className="text-sm font-medium text-slate-900" data-job-state={job.state}>{STATE_TEXT[job.state]}{job.failure_code ? ` (${job.failure_code})` : ''}</p>
      <p className="text-xs text-slate-600">
        Test traffic. Guardrail {job.target.guardrail_id} version {job.target.version}, {job.target.direction.toLowerCase()}. Dataset {job.dataset.dataset_id} version {job.dataset.dataset_version} ({job.dataset.name}).
        Queued {job.queued_at}{job.started_at ? `, started ${job.started_at}` : ''}{job.finished_at ? `, finished ${job.finished_at}` : ''}.
      </p>
      <p className="text-xs text-slate-600">{KIND_TEXT[job.dataset.evaluation_kind]}</p>
      <div className="flex gap-3 text-sm">
        {(job.state === 'queued' || job.state === 'running') && <button className="underline text-red-700" onClick={() => act(secureJobsApi.cancel)}>Cancel run</button>}
        {(job.state === 'dead_lettered' || (job.state === 'queued' && job.enqueue_state === 'pending')) && <button className="underline text-blue-700" onClick={() => act(secureJobsApi.retry)}>Retry (cases already sent are not sent again)</button>}
        {(job.state === 'queued' || job.state === 'running' || (job.state === 'succeeded' && job.scores.state !== 'recorded' && job.scores.state !== 'not_requested' && job.scores.state !== 'not_configured')) &&
          <button className="underline text-slate-700" onClick={() => act(secureJobsApi.reconcile)}>Reconcile</button>}
      </div>
      {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      <table className="w-full text-sm">
        <thead><tr className="text-left text-slate-500"><th>Case</th><th>Result</th><th>Expected</th><th>Detail</th></tr></thead>
        <tbody>
          {d.cases.map((c) => (
            <tr key={c.case_id} className="border-t border-slate-100 align-top" data-case-state={c.state}>
              <td>{c.case_id}</td>
              <td>{c.state === 'done' ? (c.outcome === 'forwarded' ? 'forwarded to the model (allowed or anonymized: the gateway does not say which)' : c.outcome) : c.state === 'error' ? `not evaluated (${c.error_code})` : c.state === 'unknown' ? `unknown: it may have been sent (${c.error_code})` : c.state === 'not_run' ? 'never sent' : c.state}</td>
              <td>{c.expected ?? '—'}</td>
              <td className="text-xs">{[...(c.policies ?? []).map((p) => `${p.policy}${p.name ? `: ${p.name}` : ''} (${p.action.toLowerCase()})`), ...(c.grounding ?? []).map((g) => `${g.type} score ${g.score} vs threshold ${g.threshold}`)].join('; ')}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {s && (
        <div className="space-y-1">
          <p className="text-xs text-slate-600">
            Allowed {s.outcomes.allowed}, blocked {s.outcomes.blocked}, anonymized {s.outcomes.anonymized}; not evaluated {s.states.error}, unknown {s.states.unknown}, never sent {s.states.not_run}, of {s.cases_total}.
          </p>
          {Object.keys(s.assessments).length > 0 && <p className="text-xs text-slate-600">Assessments reported by the guardrail: {Object.entries(s.assessments).map(([k, v]) => `${k.replace(/:/g, ' / ')} x${v}`).join('; ')}.</p>}
          <RunMetrics job={job} />
          {s.path === 'gateway_inference' ? (
            <p className="text-xs text-slate-600" data-testid="run-path">Each case was a real request through the integration's gateway ({s.model}) with your scoped key. This exercises the gateway for these cases; it does not show that all traffic is protected.</p>
          ) : (
            <p className="text-xs text-slate-600" data-testid="run-path">Each case was one standalone ApplyGuardrail call. No model was invoked and no virtual key was used, so this does not show that gateway inference is protected.</p>
          )}
          <p className="text-xs text-slate-600">
            {s.latency ? `Latency measured by this service around each call: median ${s.latency.p50_ms} ms, 95th percentile ${s.latency.p95_ms} ms over ${s.latency.count} calls.` : 'No latency was measured.'}
            {' '}{s.usage_units ? `Billing text units reported by Bedrock: ${Object.entries(s.usage_units).map(([k, v]) => `${k} ${v}`).join(', ')}.` : 'Bedrock reported no usage units.'}
            {' '}{s.tokens ? `Tokens returned by the gateway: prompt ${s.tokens.prompt_tokens ?? 0}, completion ${s.tokens.completion_tokens ?? 0}, total ${s.tokens.total_tokens ?? 0}.` : `Tokens: not available (${s.tokens_reason}).`}
            {' '}Cost: not available ({s.cost_reason}).
          </p>
        </div>
      )}
      <p className="text-xs text-slate-600" data-testid="run-scores">
        Langfuse scores: {job.scores.state}{job.scores.reason ? ` (${job.scores.reason})` : ''}
        {job.scores.items?.length ? `: ${job.scores.items.map((i) => `${i.name} ${i.state}${i.error_code ? ` (${i.error_code})` : ''}`).join('; ')}` : ''}.
        {job.audit.requested === 'recorded' ? '' : ' The audit record for the request could not be confirmed.'}
      </p>
    </div>
  );
}

interface Props { caseKind: CaseKind; title?: string }

export default function ValidationRunPanel({ caseKind, title = 'Stored validation runs' }: Props) {
  const [templateId, setTemplateId] = useState<string>();
  const [version, setVersion] = useState('1');
  const [direction, setDirection] = useState<'INPUT' | 'OUTPUT'>(caseKind === 'grounding' ? 'OUTPUT' : 'INPUT');
  const [kind, setKind] = useState<EvaluationKind>('offline_labeled');
  const [origin, setOrigin] = useState<LabelOrigin>('human_annotated');
  const [name, setName] = useState('');
  const [mode, setMode] = useState<RunMode>('standalone');
  const [integrationId, setIntegrationId] = useState('');
  const [model, setModel] = useState('');
  const [virtualKey, setVirtualKey] = useState('');
  const [keyRef, setKeyRef] = useState<string | null>(null);
  const [pending, setPending] = useState<{ id: string; message: string } | null>(null);
  const [rows, setRows] = useState<Row[]>([blank(1)]);
  const [runId, setRunId] = useState<string | undefined>(readRun);
  const [result, setResult] = useState<SourceResult<RunDetail> | null>(null);
  const [list, setList] = useState<SourceResult<RunListRow[]> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const keyRef_ = useRef<{ fingerprint: string; key: string } | null>(null);

  const labeled = kind !== 'live_traffic';
  const gateway = mode === 'gateway_inference' && caseKind === 'content';
  const set = (n: number, patch: Partial<Row>) => setRows((rs) => rs.map((r) => (r.n === n ? { ...r, ...patch } : r)));
  const grounding = caseKind === 'grounding';
  const gatewayReady = !gateway || (!!integrationId.trim() && !!model.trim() && (!!keyRef || virtualKey.length >= 8) && kind !== 'model_judge' && rows.every((r) => r.expected !== 'anonymized'));
  const complete = !!templateId && !!name.trim() && gatewayReady && rows.every((r) => r.text.trim() && (!grounding || (r.source?.trim() && r.query?.trim())) && (!labeled || r.expected));

  const refreshList = useCallback(async () => {
    try { setList(await secureJobsApi.listRuns()); } catch (e) { setList(null); setError(jobErrorMessage(e)); }
  }, []);

  const load = useCallback(async (id: string) => {
    try { setResult(await secureJobsApi.getRun(id)); setError(null); } catch (e) { setResult(null); setError(jobErrorMessage(e, 'The run could not be read.')); }
  }, []);

  useEffect(() => { void refreshList(); }, [refreshList]);
  useEffect(() => { if (runId) void load(runId); else setResult(null); }, [runId, load]);

  // Poll while the job is not final. A timeout chain, not an interval: each read schedules the next.
  const state = result?.data?.job.state;
  useEffect(() => {
    if (!runId || !state || isFinal(state)) return undefined;
    const t = setTimeout(() => { void load(runId); }, POLL_MS);
    return () => clearTimeout(t);
  }, [runId, state, result, load]);

  const open = (id: string | undefined) => { writeRun(id); setRunId(id); };

  const submit = async () => {
    setBusy(true); setError(null);
    try {
      const cases: DatasetCaseInput[] = rows.map((r) => ({
        id: r.id, text: r.text,
        ...(grounding ? { source: r.source, query: r.query } : {}),
        ...(labeled && r.expected ? { expected: r.expected as Expected } : {}),
      }));
      const decl = { name: name.trim(), evaluation_kind: kind, case_kind: caseKind, ...(labeled ? { label_origin: kind === 'model_judge' ? ('model_judge' as const) : origin } : {}), cases };
      let reference = keyRef;
      if (gateway && !reference) {  // the key leaves this page now: stored once as a write-only reference, then forgotten here
        reference = (await secureJobsApi.stageKey(virtualKey)).key_reference;
        setKeyRef(reference);
        setVirtualKey('');
      }
      const req = { template_id: templateId as string, version, direction: grounding ? ('OUTPUT' as const) : direction,
        ...(gateway ? { mode: 'gateway_inference' as const, integration_id: integrationId.trim(), model: model.trim(), key_reference: reference as string, direction: 'INPUT' as const } : {}) };
      const fingerprint = JSON.stringify({ decl, req });
      if (keyRef_.current?.fingerprint !== fingerprint) { keyRef_.current = { fingerprint, key: newIdempotencyKey() }; setPending(null); }
      const key = keyRef_.current.key; // a retry of the same submission replays; changed input is a new submission
      const ds = await secureJobsApi.createDataset(decl, `${key}-ds`);
      const out = await secureJobsApi.submitRun({ ...req, dataset_id: ds.dataset_id, dataset_version: ds.dataset_version }, `${key}-run`);
      if (out.kind === 'pending') { setPending({ id: out.approvalRequestId, message: out.message }); return; }
      setPending(null);
      open(out.job.id);
      void refreshList();
    } catch (e) { setError(jobErrorMessage(e)); } finally { setBusy(false); }
  };

  return (
    <div className="space-y-4" data-testid="validation-run-panel">
      <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
      <p className="text-xs text-slate-500">
        A run is stored and executed by a background worker on a saved guardrail version. You get a queued job at once; the results are read back from the server,
        so refreshing this page shows the same run. Runs are marked as test traffic.
      </p>

      {list && <SourceState state={list.state} source={list.source} title="Your runs">
        {list.data && list.data.length > 0 ? (
          <ul className="text-sm space-y-1" data-testid="run-list">
            {list.data.map((r) => (
              <li key={r.id}><button className={`underline ${r.id === runId ? 'font-semibold' : ''}`} onClick={() => open(r.id)}>{r.queued_at} {r.target_version} {r.state}</button></li>
            ))}
          </ul>
        ) : <p className="text-sm text-slate-600">You have no stored runs.</p>}
      </SourceState>}

      <fieldset className="space-y-2 rounded-lg border border-slate-200 p-3">
        <legend className="px-1 text-xs text-slate-600">New run</legend>
        <div className="flex flex-wrap items-end gap-3">
          <GuardrailTargetSelect onChange={setTemplateId} />
          <label className="text-sm mb-4">Version
            <input aria-label="Run guardrail version" className="block w-24 rounded-lg border border-slate-300 px-2 py-1" value={version} onChange={(e) => setVersion(e.target.value.trim())} />
          </label>
          {!grounding && (
            <label className="text-sm mb-4">Check
              <select aria-label="Run direction" className="block rounded-lg border border-slate-300 px-2 py-1" value={direction} onChange={(e) => setDirection(e.target.value as 'INPUT' | 'OUTPUT')}>
                <option value="INPUT">Input</option><option value="OUTPUT">Output</option>
              </select>
            </label>
          )}
        </div>
        {caseKind === 'content' && (
          <fieldset className="space-y-1 text-sm" data-testid="run-mode">
            <legend className="text-xs text-slate-600">What to run</legend>
            <label className="mr-4"><input type="radio" name="run-mode" checked={mode === 'standalone'} onChange={() => setMode('standalone')} /> Guardrail only</label>
            <label><input type="radio" name="run-mode" checked={mode === 'gateway_inference'} onChange={() => setMode('gateway_inference')} /> Through the gateway with my key (opt-in)</label>
          </fieldset>
        )}
        <p className="text-xs text-slate-600" data-testid="run-mode-text">{MODE_TEXT[gateway ? 'gateway_inference' : 'standalone']}</p>
        {gateway && (
          <div className="space-y-1 rounded border border-slate-200 p-2" data-testid="gateway-fields">
            <input aria-label="Integration id" className="block w-full rounded border border-slate-300 px-2 py-1 text-sm" placeholder="Integration id (sec-...)" value={integrationId} onChange={(e) => setIntegrationId(e.target.value.trim())} />
            <input aria-label="Model" className="block w-full rounded border border-slate-300 px-2 py-1 text-sm" placeholder="Model your key allows" value={model} onChange={(e) => setModel(e.target.value.trim())} />
            {keyRef ? (
              <p className="text-xs text-slate-600" data-testid="key-staged">Your key was stored as a write-only reference and cleared from this page. A reference no run uses is deleted after 24 hours. <button className="underline" onClick={() => setKeyRef(null)}>Use a different key</button></p>
            ) : (
              <input aria-label="Your scoped virtual key" type="password" autoComplete="off" className="block w-full rounded border border-slate-300 px-2 py-1 text-sm" placeholder="Your scoped virtual key (sent once, never shown again)" value={virtualKey} onChange={(e) => setVirtualKey(e.target.value)} />
            )}
          </div>
        )}
        <label className="block text-sm">Dataset name
          <input aria-label="Dataset name" className="block w-full rounded border border-slate-300 px-2 py-1" value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <label className="block text-sm">Kind of evaluation
          <select aria-label="Evaluation kind" className="block rounded border border-slate-300 px-2 py-1" value={kind} onChange={(e) => setKind(e.target.value as EvaluationKind)}>
            <option value="offline_labeled">Offline labeled test</option>
            <option value="live_traffic">Live traffic sample (unlabeled)</option>
            {!gateway && <option value="model_judge">Model-judge evaluation</option>}
          </select>
        </label>
        <p className="text-xs text-slate-600">{KIND_TEXT[kind]}</p>
        {kind === 'offline_labeled' && (
          <label className="block text-sm">Who declared the expected outcomes
            <select aria-label="Label origin" className="block rounded border border-slate-300 px-2 py-1" value={origin} onChange={(e) => setOrigin(e.target.value as LabelOrigin)}>
              <option value="human_annotated">Annotated by people</option><option value="dataset">Stored labeled dataset</option>
            </select>
          </label>
        )}
        {rows.map((r) => (
          <div key={r.n} className="rounded-lg border border-slate-200 p-2 space-y-1">
            {grounding && (<>
              <textarea aria-label={`Run case ${r.n} source`} className="w-full rounded border border-slate-300 p-1 text-sm" placeholder="Source the answer must be grounded in" value={r.source} onChange={(e) => set(r.n, { source: e.target.value })} />
              <input aria-label={`Run case ${r.n} question`} className="w-full rounded border border-slate-300 p-1 text-sm" placeholder="User question" value={r.query} onChange={(e) => set(r.n, { query: e.target.value })} />
            </>)}
            <textarea aria-label={`Run case ${r.n} text`} className="w-full rounded border border-slate-300 p-1 text-sm" placeholder={grounding ? 'Model response to check' : 'Text to check'} value={r.text} onChange={(e) => set(r.n, { text: e.target.value })} />
            <div className="flex items-center gap-2 text-xs">
              {labeled && (
                <label>Expected
                  <select aria-label={`Run case ${r.n} expected`} className="ml-1 rounded border border-slate-300" value={r.expected ?? ''} onChange={(e) => set(r.n, { expected: (e.target.value || undefined) as Expected | undefined })}>
                    <option value="">Choose</option><option value="allowed">Allowed</option><option value="blocked">Blocked</option>{!gateway && <option value="anonymized">Anonymized</option>}
                  </select>
                </label>
              )}
              {rows.length > 1 && <button className="text-red-700 underline" onClick={() => setRows((rs) => rs.filter((x) => x.n !== r.n))}>Remove case</button>}
            </div>
          </div>
        ))}
        {rows.length < 200 && <button className="text-sm text-blue-700 underline" onClick={() => setRows((rs) => [...rs, blank(Math.max(...rs.map((x) => x.n)) + 1)])}>Add case</button>}
        <div>
          <button className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm text-white disabled:opacity-50" disabled={busy || !complete} onClick={submit}>
            {busy ? 'Submitting' : pending ? 'Send the same request again (after approval)' : `Submit ${rows.length} case${rows.length === 1 ? '' : 's'} as a stored run`}
          </button>
        </div>
      </fieldset>

      {pending && (
        <p role="status" data-testid="run-pending" className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">
          Waiting for approval (request {pending.id}). Nothing has been queued, reserved or sent{gateway ? ', and no request has reached the gateway' : ''}. After approval, send the same request again with the button above.
        </p>
      )}
      {error && <p role="alert" className="text-sm text-red-700">{error}{runId && <> <button className="underline" onClick={() => { void load(runId); }}>Read it again</button></>}</p>}
      {result && <SourceState state={result.state} source={result.source} title="Run"><RunView result={result} onChanged={() => { if (runId) void load(runId); void refreshList(); }} /></SourceState>}
    </div>
  );
}
