import { useEffect, useState } from 'react';
import { secureGatewayApi, type PublicIntegration, type UsageSummary } from '../../api/llmGateway';
import { isMeasured, unavailableResult, type SourceResult } from '../../api/secure';
import { SourceKpi, SourceState } from '../secure/SourceState';

/** Usage and spend from LiteLLM; Langfuse only says how much of it is traced. */
export default function SpendDashboard({ integration }: { integration: PublicIntegration }) {
  const [days, setDays] = useState(7);
  const [loaded, setLoaded] = useState<{ days: number; res: SourceResult<UsageSummary> } | null>(null);
  useEffect(() => {
    secureGatewayApi.usage(integration.id, days).then((res) => setLoaded({ days, res }))
      .catch(() => setLoaded({ days, res: unavailableResult('ck-correlation', integration.region, 'request_failed') }));
  }, [integration.id, integration.region, days]);
  // A result for another window is never shown as this window's.
  const res = loaded?.days === days ? loaded.res : null;
  return (
    <div className="space-y-4" data-testid="gateway-usage">
      <select value={days} onChange={(e) => setDays(Number(e.target.value))} className="px-2 py-1 border rounded text-sm">
        <option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option><option value={30}>Last 30 days</option>
      </select>
      {!res ? <p className="text-sm text-slate-500">Loading usage…</p> : (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <SourceKpi label="Spend (USD)" result={res} format={(d) => d.production.cost_usd.toFixed(4)} />
            <SourceKpi label="Requests" result={res} format={(d) => String(d.production.logical_requests)} />
            <SourceKpi label="Tokens" result={res} format={(d) => d.production.total_tokens.toLocaleString()} />
            <SourceKpi label="Test requests" result={res} format={(d) => String(d.test.logical_requests)} />
          </div>
          <SourceState title="Usage" state={res.state} source={res.source}>
            {isMeasured(res) && (
              <>
                <p className="text-xs text-slate-500 mb-2">
                  Trace coverage: {res.data.trace_coverage.state}
                  {res.data.trace_coverage.attempts_traced != null ? ` · ${res.data.trace_coverage.attempts_traced} traced` : ''}
                  {res.data.trace_coverage.attempts_untraced != null ? ` · ${res.data.trace_coverage.attempts_untraced} not traced` : ''}
                </p>
                <table className="w-full text-sm">
                  <thead><tr className="text-left text-xs text-slate-500"><th>Model</th><th>Attempts</th><th>Tokens</th><th>USD</th></tr></thead>
                  <tbody>{res.data.by_model.map((m) => (
                    <tr key={m.model} className="border-t border-slate-100"><td className="font-mono text-xs">{m.model}</td>
                      <td>{m.attempts}</td><td>{m.total_tokens.toLocaleString()}</td><td>{m.cost_usd.toFixed(4)}</td></tr>
                  ))}</tbody>
                </table>
              </>
            )}
          </SourceState>
        </>
      )}
    </div>
  );
}
