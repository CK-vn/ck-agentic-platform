import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { secureGatewayApi, type PublicIntegration } from '../api/llmGateway';
import { unavailableResult, type SourceResult } from '../api/secure';

export const INTEGRATION_PARAM = 'gateway';

/**
 * Which binding the page is about. Never "the first one the scan returned": an explicit
 * `?gateway=<id>` that exists wins; a registry with exactly one binding selects it; with
 * several, nothing is selected until the user chooses. Ordering of the list is irrelevant.
 */
export function selectIntegration(list: readonly PublicIntegration[], requested: string | null): PublicIntegration | null {
  if (requested) return list.find((i) => i.id === requested) ?? null;
  return list.length === 1 ? list[0] : null;
}

/** Registry bindings plus the selected one. The selection lives in the URL, not in storage. */
export function useSecureIntegration() {
  const [params, setParams] = useSearchParams();
  const [result, setResult] = useState<SourceResult<PublicIntegration[]> | null>(null);
  const requested = params.get(INTEGRATION_PARAM);

  useEffect(() => {
    secureGatewayApi.listIntegrations().then(setResult,
      () => setResult(unavailableResult('ck-integration-registry', 'n/a', 'request_failed')));
  }, []);

  const list = result?.data ?? [];
  const selected = selectIntegration(list, requested);
  const select = useCallback((id: string) => {
    setParams((prev) => { const next = new URLSearchParams(prev); next.set(INTEGRATION_PARAM, id); return next; });
  }, [setParams]);

  return { result, list, selected, requested, select, loading: result === null };
}
