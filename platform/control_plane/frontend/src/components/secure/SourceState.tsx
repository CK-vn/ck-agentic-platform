/**
 * SourceState — one place that decides what a Secure panel may show for a data source.
 *
 *   live / empty            children render; a small badge names the system and fetch time.
 *   partial / stale         children render WITH a warning (incomplete / old data).
 *   not_configured          children do NOT render. No request was made; says so.
 *   unavailable             children do NOT render. A request failed; says so. Never zero.
 *
 * Callers pass the result's `state` and `source` (see `api/secure.ts`). Children are only
 * mounted for states that carry a measurement, so a KPI cannot be built from a failure.
 */
import type { ReactNode } from 'react';
import { isMeasured, type SourceInfo, type SourceResult, type SourceState as State } from '../../api/secure';

interface Props {
  state: State;
  source: SourceInfo;
  /** Short name of the capability, e.g. "Guardrail metrics". Used in the banner heading. */
  title?: string;
  children?: ReactNode;
}

const BANNER: Record<State, { label: string; tone: string }> = {
  live: { label: 'Live', tone: 'border-emerald-200 bg-emerald-50 text-emerald-800' },
  empty: { label: 'Measured: no data in window', tone: 'border-slate-200 bg-slate-50 text-slate-700' },
  partial: { label: 'Partial data', tone: 'border-amber-200 bg-amber-50 text-amber-900' },
  stale: { label: 'Stale data', tone: 'border-amber-200 bg-amber-50 text-amber-900' },
  not_configured: { label: 'Not configured', tone: 'border-slate-300 bg-slate-50 text-slate-700' },
  unavailable: { label: 'Source unavailable', tone: 'border-red-200 bg-red-50 text-red-800' },
};

const DETAIL: Record<State, string> = {
  live: '',
  empty: 'The source answered successfully and reported nothing in this window.',
  partial: 'At least one source did not answer, so these figures may be under-counted.',
  stale: 'The latest refresh failed. Showing the last successful read.',
  not_configured: 'No data source is connected to this capability yet. Nothing is measured or simulated here.',
  unavailable: 'The source did not return a measurement. This is an error, not zero.',
};

export function SourceState({ state, source, title, children }: Props) {
  const b = BANNER[state];
  const showChildren = state === 'live' || state === 'empty' || state === 'partial' || state === 'stale';
  return (
    <div data-source-state={state}>
      <div role={state === 'unavailable' ? 'alert' : 'status'} className={`mb-4 rounded-lg border px-4 py-3 text-sm ${b.tone}`}>
        <div className="font-semibold">
          {title ? `${title}: ` : ''}
          {b.label}
        </div>
        {DETAIL[state] && <p className="mt-1">{DETAIL[state]}</p>}
        {source.reason && <p className="mt-1">Reason: {source.reason}</p>}
        <p className="mt-1 text-xs opacity-80">
          Source: {source.system}
          {source.gateway_id ? ` · gateway ${source.gateway_id}` : ''}
          {source.project_id ? ` · project ${source.project_id}` : ''}
          {state !== 'not_configured' && source.region ? ` · ${source.region}` : ''}
          {state !== 'not_configured' && source.window_start && source.window_end
            ? ` · window ${source.window_start} to ${source.window_end}`
            : ''}
          {state !== 'not_configured' && source.fetched_at ? ` · checked ${source.fetched_at}` : ''}
          {(state === 'stale' || state === 'unavailable') && source.last_success_at
            ? ` · last success ${source.last_success_at}`
            : ''}
          {source.expected_delay_s ? ` · expected delay ${source.expected_delay_s}s` : ''}
        </p>
      </div>
      {showChildren && children}
    </div>
  );
}

export default SourceState;

/**
 * One KPI tile driven by a SourceResult. The value shows only for a measured result;
 * everything else shows an em dash plus the state label, so a missing source can never
 * look like a number. `format` receives the measured data.
 */
export function SourceKpi<T>({
  label,
  result,
  format,
}: {
  label: string;
  result: SourceResult<T> | null | undefined;
  format: (data: T) => string;
}) {
  const measured = isMeasured(result);
  const state: State = result ? result.state : 'not_configured';
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4" data-kpi-state={state}>
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</div>
      <div className="mt-2 text-2xl font-bold text-slate-900">{measured ? format(result.data) : '—'}</div>
      <div className="mt-1 text-[10px] text-slate-500">
        {measured && (state === 'partial' || state === 'stale') ? `${BANNER[state].label}: may be incomplete` : BANNER[state].label}
      </div>
    </div>
  );
}

/** Empty-state panel for a capability with no backing source. Optional `children` hold honest next steps (links). */
export function NotConfiguredPanel({
  title,
  system,
  reason,
  children,
}: {
  title: string;
  system: string;
  reason: string;
  children?: ReactNode;
}) {
  return (
    <>
      <SourceState
        title={title}
        state="not_configured"
        source={{ system, region: 'n/a', fetched_at: '', complete: false, reason }}
      />
      {children}
    </>
  );
}
