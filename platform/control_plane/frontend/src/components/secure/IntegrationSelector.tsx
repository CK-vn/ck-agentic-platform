import type { PublicIntegration } from '../../api/llmGateway';

/** Explicit gateway choice. Shows region and endpoint so two gateways cannot be confused. */
export default function IntegrationSelector({
  list, selectedId, onSelect,
}: { list: readonly PublicIntegration[]; selectedId: string | null; onSelect: (id: string) => void }) {
  return (
    <label className="block" data-testid="integration-selector">
      <span className="block text-xs font-medium text-slate-600 mb-1">Gateway</span>
      <select
        value={selectedId ?? ''}
        onChange={(e) => e.target.value && onSelect(e.target.value)}
        className="w-full max-w-xl px-3 py-2 border border-slate-200 rounded-lg text-sm"
      >
        <option value="" disabled>Choose a gateway…</option>
        {[...list].sort((a, b) => a.gateway_id.localeCompare(b.gateway_id)).map((i) => (
          <option key={i.id} value={i.id}>
            {i.gateway_id} · {i.region} · {i.gateway_endpoint.replace(/^https:\/\//, '')}
          </option>
        ))}
      </select>
    </label>
  );
}
