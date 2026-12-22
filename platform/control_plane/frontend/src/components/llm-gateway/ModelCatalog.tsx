import { useEffect, useState } from 'react';
import { secureGatewayApi, type ModelStatus, type PublicIntegration } from '../../api/llmGateway';
import { isMeasured, unavailableResult, type SourceResult } from '../../api/secure';
import { SourceState } from '../secure/SourceState';

const TONE: Record<ModelStatus['state'], string> = {
  available: 'bg-emerald-100 text-emerald-700', configured: 'bg-slate-100 text-slate-700',
  permission_denied: 'bg-red-100 text-red-700', unverified: 'bg-amber-100 text-amber-800',
};

/** Configured (stored config), served (/v1/models) and Bedrock access are separate facts. */
export default function ModelCatalog({ integration }: { integration: PublicIntegration }) {
  const [res, setRes] = useState<SourceResult<ModelStatus[]> | null>(null);
  useEffect(() => {
    secureGatewayApi.listModels(integration.id).then(setRes)
      .catch(() => setRes(unavailableResult('litellm', integration.region, 'request_failed')));
  }, [integration.id, integration.region]);
  if (!res) return <p className="text-sm text-slate-500">Loading models…</p>;
  return (
    <SourceState title="Models" state={res.state} source={res.source}>
      {isMeasured(res) && (
        <table className="w-full text-sm" data-testid="model-catalog">
          <thead><tr className="text-left text-xs text-slate-500"><th>Model</th><th>State</th><th>Configured</th><th>Served</th><th>Bedrock access</th></tr></thead>
          <tbody>
            {res.data.map((m) => (
              <tr key={m.model} className="border-t border-slate-100">
                <td className="font-mono text-xs">{m.model}</td>
                <td><span className={`px-2 py-0.5 rounded-full text-xs ${TONE[m.state]}`}>{m.state.replace('_', ' ')}</span></td>
                <td className="text-xs">{m.configured ? 'yes' : 'no'}</td>
                <td className="text-xs">{m.served === null ? 'unknown' : m.served ? 'yes' : 'no'}</td>
                <td className="text-xs">{m.access}{m.access_reason ? ` (${m.access_reason})` : ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="text-xs text-slate-500 mt-2">A model agreement is never accepted from CK; an account admin does that in Bedrock.</p>
    </SourceState>
  );
}
