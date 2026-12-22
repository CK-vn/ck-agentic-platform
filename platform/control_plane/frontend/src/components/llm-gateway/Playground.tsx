import { useEffect, useRef, useState } from 'react';
import { secureGatewayApi, type PublicIntegration } from '../../api/llmGateway';
import { deployErrorMessage } from '../../api/client';

/**
 * One chat completion through the selected gateway with the caller's OWN scoped key. The
 * master key is never used. This exercises Chat Completions only; it says nothing about
 * Responses-API or other client compatibility.
 */
export default function Playground({ integration, models }: { integration: PublicIntegration; models: string[] }) {
  const [model, setModel] = useState('');
  const [key, setKey] = useState('');
  const [prompt, setPrompt] = useState('');
  const [answer, setAnswer] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const abort = useRef<AbortController | null>(null);

  useEffect(() => () => abort.current?.abort(), []);
  useEffect(() => { setModel(''); setAnswer(null); setError(null); }, [integration.id]);

  const send = async () => {
    setAnswer(null); setError(null);
    const ctrl = new AbortController();
    abort.current = ctrl;
    setSending(true);
    const timer = setTimeout(() => ctrl.abort(), 60_000);
    try {
      const out = await secureGatewayApi.playground(integration.id,
        { model, virtual_key: key, max_tokens: 300, messages: [{ role: 'user', content: prompt }] }, ctrl.signal);
      setAnswer(out?.choices?.[0]?.message?.content ?? JSON.stringify(out));
    } catch (e) {
      setError(ctrl.signal.aborted ? 'Cancelled or timed out; the gateway may still have processed the request.' : deployErrorMessage(e, 'Request failed'));
    } finally {
      clearTimeout(timer);
      abort.current = null;
      setSending(false);
    }
  };

  return (
    <div className="space-y-3 max-w-2xl" data-testid="gateway-playground">
      <select value={model} onChange={(e) => setModel(e.target.value)} className="w-full px-3 py-2 border rounded-lg text-sm">
        <option value="">Choose a model…</option>
        {models.map((m) => <option key={m} value={m}>{m}</option>)}
      </select>
      <input type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)}
        placeholder="Your scoped virtual key" className="w-full px-3 py-2 border rounded-lg text-sm font-mono" />
      <textarea value={prompt} onChange={(e) => setPrompt(e.target.value)} rows={4} className="w-full px-3 py-2 border rounded-lg text-sm" />
      <div className="flex gap-2">
        <button type="button" disabled={!model || !key || !prompt || sending} onClick={send}
          className="px-4 py-2 bg-slate-800 disabled:opacity-50 text-white text-sm rounded-lg">Send</button>
        <button type="button" disabled={!sending} onClick={() => abort.current?.abort()} className="px-3 py-2 text-sm text-slate-600">Cancel</button>
      </div>
      {answer !== null && <pre className="whitespace-pre-wrap rounded bg-slate-50 p-3 text-sm">{answer}</pre>}
      {error && <p className="text-xs text-red-600">{error}</p>}
    </div>
  );
}
