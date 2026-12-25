/**
 * GuardrailPublishPanel: ask for the current DRAFT to become a numbered version.
 *
 * Opening this panel sends nothing. The approval itself publishes, so this page only knows the
 * outcome after it asked the server about the same request again (`publishFlow`).
 */
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { roleGate } from '../govern/rbacGate';
import { useCallerRole } from '../govern/useCallerRole';
import { forgetPublish, savedPublish, sendPublish, type PublishState } from './publishFlow';

const RequestId = ({ id }: { id?: string }) => (id ? <> <span className="font-mono">{id}</span></> : null);

export function PublishStatus({ state }: { state: PublishState }) {
  switch (state.kind) {
    case 'sent':
      return (
        <p role="status" data-testid="publish-sent" className="text-sm text-amber-900">
          You asked for a version earlier{state.requestId ? <> with request<RequestId id={state.requestId} /></> : ', and no answer arrived'}.
          This page does not know what has happened to it since: approving it in
          the <Link to="/operate/approvals" className="underline">Approval Queue</Link> already publishes the version.
          Check the request to see its result. If it was approved and has not run, checking runs it.
        </p>
      );
    case 'waiting':
      return (
        <p role="status" data-testid="publish-waiting" className="text-sm text-amber-900">
          Waiting for approval. This request has not published anything yet.
          {state.requiredRole ? ` It needs ${state.quorum ?? 1} approval${(state.quorum ?? 1) === 1 ? '' : 's'} from ${state.requiredRole} users other than you.` : ''}
          {state.expiresAt ? ` It expires on ${new Date(state.expiresAt).toLocaleString()}.` : ''}{' '}
          Request<RequestId id={state.requestId} /> is in the <Link to="/operate/approvals" className="underline">Approval Queue</Link>.
          Approving it publishes the version. Check the request here to see the result. If it was approved and has not run, checking runs it.
        </p>
      );
    case 'published':
      return <p role="status" data-testid="publish-done" className="text-sm text-emerald-800">Version {state.version} is published. Gateways keep the version they are bound to until you change the binding.</p>;
    case 'refused':
      return <p role="alert" data-testid="publish-refused" className="text-sm text-red-700">{state.message}</p>;
    case 'changed':
      return (
        <p role="alert" data-testid="publish-changed" className="text-sm text-amber-900">
          Request<RequestId id={state.requestId} /> no longer matches the guardrail or its approval rules, so the server will not run it now.
          Check the versions, then make a new request if you still need one.
        </p>
      );
    case 'unknown':
      return (
        <p role="alert" data-testid="publish-unknown" className="text-sm text-red-700">
          The server has no confirmed result for this request<RequestId id={state.requestId} />. AWS may or may not have published a version, or may still be doing it.
          It will not be run again. An administrator can record what happened; then check the request again.
          Check the versions before you make a new request.
        </p>
      );
    case 'error':
      return <p role="alert" data-testid="publish-error" className="text-sm text-red-700">No result for this request<RequestId id={state.requestId} />: {state.message}. It may have arrived all the same. Trying again asks about the same request.</p>;
    default:
      return null;
  }
}

const BUTTON: Record<PublishState['kind'], string> = {
  idle: 'Request to publish a version', sent: 'Check the request', waiting: 'Check the request', error: 'Try again',
  published: 'Request another version', refused: 'Make a new request', changed: 'Make a new request', unknown: 'Check the request again',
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

  const send = async (anew: boolean) => {
    if (anew) forgetPublish(window.localStorage, templateId);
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
      <button type="button" onClick={() => send(state.kind === 'changed')} disabled={busy || !gate.allowed} data-testid="publish-submit"
        className="px-4 py-2 rounded-lg bg-slate-900 text-white text-sm disabled:opacity-50">
        {busy ? 'Sending…' : BUTTON[state.kind]}
      </button>
      {state.kind === 'unknown' && (
        <button type="button" onClick={() => send(true)} disabled={busy || !gate.allowed} data-testid="publish-anew"
          className="ml-2 px-4 py-2 rounded-lg border border-slate-300 text-sm disabled:opacity-50">
          Versions checked, make a new request
        </button>
      )}
    </section>
  );
}
