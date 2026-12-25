/** Gateway-recorded usage for one session. Reads only; figures are never summed or defaulted. */
import { useEffect, useState } from 'react';
import { codingPilotApi, type PilotUsage } from '../../../api/codingPilot';
import { Button } from '../../ui/button';
import { FailureNotice, Panel, TD, TH } from './CodingPilotViews';
import { describeFailure, formatTime, measure, reported, usageNotice, type Failure, type Read } from './codingPilotModel';

export function UsageView({ read, onMore, moreFailure }: {
  read: Read<PilotUsage>;
  onMore: () => void;
  moreFailure: Failure | null;
}) {
  const notice = read.status === 'ok' ? usageNotice(read.data.state, read.data.reason) : null;
  return (
    <Panel title="Model usage" note="Source: LiteLLM gateway records for this session's key, at most the last 30 days.">
      {read.status === 'loading' && <p className="text-sm text-slate-500" role="status">Loading…</p>}
      {read.status === 'error' && <FailureNotice failure={read.failure} />}
      {notice && <div className={`text-sm ${notice.tone === 'warn' ? 'text-amber-700' : 'text-slate-600'}`}>{notice.text}</div>}
      {read.status === 'ok' && read.data.items.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead><tr className="border-b border-slate-200">
              <th className={TH}>Started</th><th className={TH}>Model</th><th className={TH}>Input tokens</th>
              <th className={TH}>Output tokens</th><th className={TH}>Total tokens</th><th className={TH}>Cost</th><th className={TH}>Request</th>
            </tr></thead>
            <tbody>
              {read.data.items.map((row, i) => (
                <tr key={row.attempt_id ?? i} className="border-b border-slate-100">
                  <td className={TD}>{formatTime(row.started_at ?? undefined)}</td>
                  <td className={TD}>{reported(row.model)}</td>
                  <td className={TD}>{measure(row.input_tokens)}</td>
                  <td className={TD}>{measure(row.output_tokens)}</td>
                  <td className={TD}>{measure(row.total_tokens)}</td>
                  <td className={TD}>{measure(row.cost_usd, '$')}</td>
                  <td className={TD}><span className="font-mono text-[10px] break-all">{reported(row.logical_request_id)}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {read.status === 'ok' && read.data.next_cursor && (
        <Button variant="outline" size="sm" className="mt-2" onClick={onMore}>Load more usage</Button>
      )}
      {moreFailure && <div className="mt-2"><FailureNotice failure={moreFailure} /></div>}
      {read.status === 'ok' && (
        <p className="text-[10px] text-slate-400 mt-2">
          {read.data.fetched_at ? `Fetched from the gateway at ${formatTime(read.data.fetched_at)}` : `Read from the control plane at ${formatTime(read.readAt)}`}
        </p>
      )}
    </Panel>
  );
}

export function useSessionUsage(sessionId: string | null, version: number) {
  const [snapshot, setSnapshot] = useState<{ sessionId: string; read: Read<PilotUsage> } | null>(null);
  const [moreError, setMoreError] = useState<{ snapshot: typeof snapshot; failure: Failure } | null>(null);
  const read: Read<PilotUsage> = snapshot && snapshot.sessionId === sessionId
    ? snapshot.read : { status: 'loading' };

  useEffect(() => {
    if (!sessionId) return;
    let cancelled = false;
    codingPilotApi.getUsage(sessionId).then(
      data => {
        if (cancelled) return;
        setSnapshot({ sessionId, read: { status: 'ok', data, readAt: new Date().toISOString() } });
        setMoreError(null);
      },
      error => {
        if (!cancelled) setSnapshot({ sessionId, read: { status: 'error', failure: describeFailure(error) } });
      },
    );
    return () => { cancelled = true; };
  }, [sessionId, version]);

  const more = async () => {
    if (!sessionId || read.status !== 'ok' || !read.data.next_cursor) return;
    try {
      const page = await codingPilotApi.getUsage(sessionId, read.data.next_cursor);
      // A failed or unconfigured later page carries no rows; keep what was read and say so.
      if (page.state === 'unavailable' || page.state === 'not_configured') {
        setMoreError({ snapshot, failure: { title: 'The next page could not be read', message: page.reason ?? page.state } });
        return;
      }
      setSnapshot(current => current === snapshot ? {
        sessionId, read: { status: 'ok', data: { ...page, items: [...read.data.items, ...page.items] },
          readAt: new Date().toISOString() },
      } : current);
      setMoreError(null);
    } catch (error) {
      setMoreError({ snapshot, failure: describeFailure(error) });
    }
  };

  const moreFailure = moreError && moreError.snapshot === snapshot ? moreError.failure : null;
  return { read, onMore: () => void more(), moreFailure };
}
