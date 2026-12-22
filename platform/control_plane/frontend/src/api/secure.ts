/**
 * Secure source contract (frontend side). Frozen shape; the Python equivalents live in
 * `backend/src/secure/contracts.py` (lane D). Do not rename fields without the coordinator.
 *
 * RULES THE UI MUST HOLD
 *  - A number is shown only when `state` is live | empty | partial | stale AND `data` is
 *    not null. Zero is shown only after a successful measurement (`empty`, or `live` with
 *    a measured 0). An upstream failure is `unavailable`, never 0 and never empty.
 *  - `not_configured` and `unavailable` carry no data and render no KPI.
 *  - `partial` (some sources failed, `source.complete === false`) and `stale` (old data
 *    after a failed refresh) always show a warning next to the number.
 */

export type SourceState =
  | 'live'
  | 'empty'
  | 'not_configured'
  | 'unavailable'
  | 'partial'
  | 'stale';

export interface SourceInfo {
  system: string;
  gateway_id?: string;
  project_id?: string;
  region: string;
  window_start?: string;
  window_end?: string;
  fetched_at: string;
  last_success_at?: string;
  expected_delay_s?: number;
  complete: boolean;
  reason?: string;
}

export interface SourceResult<T> {
  state: SourceState;
  data: T | null;
  source: SourceInfo;
  next_cursor?: string;
}

/** States in which `data` may be rendered as a measurement. */
const MEASURED_STATES: ReadonlySet<SourceState> = new Set<SourceState>([
  'live',
  'empty',
  'partial',
  'stale',
]);

/** True when `result.data` may be shown as a number/table. Never true for not_configured/unavailable. */
export function isMeasured<T>(result: SourceResult<T> | null | undefined): result is SourceResult<T> & { data: T } {
  return !!result && MEASURED_STATES.has(result.state) && result.data !== null && result.data !== undefined;
}

/**
 * Build the result for a capability that has no backing source yet. No request is made,
 * so there is no fetch time to claim; `fetched_at` is the moment this value was built.
 */
export function notConfiguredResult(system: string, reason: string): SourceResult<never> {
  return {
    state: 'not_configured',
    data: null,
    source: { system, region: 'n/a', fetched_at: new Date().toISOString(), complete: false, reason },
  };
}

/** Build the result for a source that was asked and failed (403, timeout, 5xx, ...). */
export function unavailableResult(system: string, region: string, reason: string): SourceResult<never> {
  return {
    state: 'unavailable',
    data: null,
    source: { system, region, fetched_at: new Date().toISOString(), complete: false, reason },
  };
}
