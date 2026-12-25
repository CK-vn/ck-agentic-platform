/**
 * GuardrailPublishPanel: ask for the current DRAFT to become a numbered version.
 *
 * Nothing is published by opening this panel or by an approval alone. The person who asked sends
 * the request again after it is approved, and the server then publishes once (`publishFlow`).
 */
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { roleGate } from '../govern/rbacGate';
import { useCallerRole } from '../govern/useCallerRole';
import { forgetPublish, savedPublish, sendPublish, type PublishState } from './publishFlow';

export function PublishStatus({ state }: { state: PublishState }) {
  switch (state.kind) {
    case 'waiting':
      return (
        <p role="status" data-testid="publish-waiting" className="text-sm text-amber-900">
          Waiting for approval. Nothing has been published.
          {state.requiredRole ? ` It needs ${state.quorum ?? 1} approval${(state.quorum ?? 1) === 1 ? '' : 's'} from ${state.requiredRole} users other than you.` : ''}
          {state.expiresAt ? ` It expires on ${new Date(state.expiresAt).toLocaleString()}.` : ''}{' '}
          Request <span className="font-mono">{state.requestId}</span> is in the <Link to="/operate/approvals" className="underline">Approval Queue</Link>.
          After it is approved, come back here and finish publishing.
        </p>
      );
    case 'published':
      return <p role="status" data-testid="publish-done" className="text-sm text-emerald-800">Version {state.version} is published. Gateways keep the version they are bound to until you change the binding.</p>;
    case 'refused':
      return <p role="alert" data-testid="publish-refused" className="text-sm text-red-700">{state.message}</p>;
    case 'changed':
      return (
        <p role="alert" data-testid="publish-changed" className="text-sm text-amber-900">
          The guardrail changed after this request was made, or the request already ran. This request did not publish anything now.
          Check the versions, then make a new request if you still need one.
        </p>
      );
    case 'unknown':
      return (
        <p role="alert" data-testid="publish-unknown" className="text-sm text-red-700">
          AWS may or may not have published a version{state.requestId ? <> for request <span className="font-mono">{state.requestId}</span></> : null}. It will not be tried again.
          Check the versions before you make a new request.
        </p>
      );
    case 'error':
      return <p role="alert" data-testid="publish-error" className="text-sm text-red-700">The request did not go through: {state.message}. You can try again; it stays the same request.</p>;
    default:
      return null;
  }
}

const BUTTON: Record<PublishState['kind'], string> = {
  idle: 'Request to publish a version', waiting: 'Check approval and publish', error: 'Try again',
  published: 'Request another version', refused: 'Make a new request', changed: 'Make a new request', unknown: 'Versions checked, make a new request',
};

interface Props {
  templateId: string;
  hasVersion: boolean;
  /** Read the versions again: something may have changed in AWS. */
  onSettled: () => void;
}

export default function GuardrailPublishPanel({ templateId, hasVersion, onSettled }: Props) {
  const [state, setState] = useState<PublishState>(() => savedPublish(window.localStorage, templateId));
  const [busy, setBusy] = useState(false);
  const { roleLevel, read } = useCallerRole();
  const gate = roleGate(read ? roleLevel : null, 'OPERATOR', 'Publishing a guardrail version');

  const send = async () => {
    if (state.kind === 'unknown') forgetPublish(window.localStorage, templateId);
    setBusy(true);
    const next = await sendPublish(window.localStorage, templateId);
    setState(next);
    setBusy(false);
    if (next.kind !== 'waiting') onSettled(); // also after an error: the answer may be lost, not the publish
  };

  return (
    <section className="rounded-lg border border-slate-200 p-4 space-y-2" data-testid="publish-panel" data-publish-state={state.kind}>
      <h3 className="text-sm font-semibold text-slate-900">Publish a version</h3>
      <p className="text-sm text-slate-600">
        {hasVersion
          ? 'Publishing saves the current DRAFT as the next version number.'
          : 'This guardrail has only a DRAFT. Checks and gateways need a published version number, because a DRAFT can change at any time.'}
        {' '}An administrator approves it first.
      </p>
      <PublishStatus state={state} />
      {gate.reason && <p className="text-xs text-amber-900">{gate.reason}</p>}
      <button type="button" onClick={send} disabled={busy || !gate.allowed} data-testid="publish-submit"
        className="px-4 py-2 rounded-lg bg-slate-900 text-white text-sm disabled:opacity-50">
        {busy ? 'Sending…' : BUTTON[state.kind]}
      </button>
    </section>
  );
}
