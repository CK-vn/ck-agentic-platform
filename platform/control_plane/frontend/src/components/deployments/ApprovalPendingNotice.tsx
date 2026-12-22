import { Link } from 'react-router-dom';
import type { DeployApprovalPending } from '../../api/client';

/** Where the requester resumes a gated create after approval (re-types secret inputs). */
export function resumeHref(approvalRequestId: string): string {
  return `/deployments/create?resume=${encodeURIComponent(approvalRequestId)}`;
}

/** Field names like "parameters.master_key" shown as "master_key". */
export function writeOnlyLabel(field: string): string {
  return field.startsWith('parameters.') ? field.slice('parameters.'.length) : field;
}

/**
 * A gated operation that is WAITING, not failing: nothing was provisioned, the request is
 * in the Approval Queue, and (for a create with secret inputs) the requester resumes it
 * after approval. Styled as information (amber), never as a deployment failure (red).
 */
export default function ApprovalPendingNotice({
  pending,
  operation = 'deployment',
  onDismiss,
}: {
  pending: DeployApprovalPending;
  operation?: string;
  onDismiss?: () => void;
}) {
  const fields = pending.write_only_fields || [];
  // Only a create with secret inputs needs the requester again; everything else is
  // dispatched by the final approving vote.
  const resumable = fields.length > 0;
  const expires = pending.expires_at ? new Date(pending.expires_at) : null;
  return (
    <div role="status" data-testid="approval-pending-notice"
      className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 space-y-2">
      <div className="font-semibold">Waiting for approval — nothing has been provisioned yet</div>
      <div className="text-xs leading-relaxed">
        This {operation} needs {pending.quorum} approval{pending.quorum === 1 ? '' : 's'} from{' '}
        {pending.required_role || 'ADMIN'} user{pending.quorum === 1 ? '' : 's'} other than you
        {pending.policy_name ? <> (policy <span className="font-mono">{pending.policy_name}</span>)</> : null}
        {expires && !Number.isNaN(expires.getTime()) ? <>, before {expires.toLocaleString()}</> : null}.
        Request <span className="font-mono">{pending.approval_request_id.slice(0, 16)}…</span> is in the{' '}
        <Link to="/operate/approvals" className="underline">Approval Queue</Link>.
      </div>
      {fields.length > 0 && (
        <div className="text-xs leading-relaxed">
          Secret inputs ({fields.map(writeOnlyLabel).join(', ')}) were <strong>not stored</strong> and have been
          cleared from this page. After approval, resume the request and type them again.
        </div>
      )}
      {!resumable && (
        <div className="text-xs">It runs automatically when the final approval is recorded.</div>
      )}
      <div className="flex gap-3 text-xs">
        {resumable && (
          <Link to={resumeHref(pending.approval_request_id)} className="font-semibold underline">
            Resume after approval
          </Link>
        )}
        {onDismiss && <button type="button" onClick={onDismiss} className="underline">Dismiss</button>}
      </div>
    </div>
  );
}
