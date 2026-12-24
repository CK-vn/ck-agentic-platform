import type { ApprovalRequest, ApprovalReview, ApprovalReviewItem } from './api';
import { gatewayImage, ROUTING, targetLine } from './approvalReviewText';

/**
 * What the approver is about to approve. Everything here comes from the server's `review`,
 * built from the payload the approval binds: nothing is derived in the browser, so the text
 * on screen cannot describe a different command from the one that runs.
 */

const WITHHELD: Record<string, string> = {
  'write-only': 'supplied separately, not stored',
  sensitive: 'withheld: looks like a credential',
};

function source(review: ApprovalReview): string {
  const s = review.source;
  if (s.kind === 'git-commit') return `Git commit ${s.commit} (${s.repository}, branch ${s.branch})`;
  if (s.kind === 'existing-deployment') return `Existing deployment ${s.deployment_id}`;
  if (s.kind === 'platform-files') return 'Files shipped with the platform. Their content is part of the revision below; a changed file needs a new approval.';
  if (s.kind === 'platform-registry') return 'The integration registry of this platform';
  return 'Not recorded';
}

function Items({ title, items }: { title: string; items: ApprovalReviewItem[] }) {
  if (items.length === 0) return null;
  return (
    <div>
      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mt-2">{title}</div>
      {/* Name above value: this sits in a narrow table cell, where two columns leave the value no room. */}
      <dl className="space-y-1 text-[11px]">
        {items.map((i, n) => (
          <div key={`${i.name}-${n}`}>
            <dt className="font-mono text-slate-500 break-all">{i.name}</dt>
            <dd className="font-mono text-slate-800 break-all pl-2">
              {i.withheld
                ? <span className="italic text-slate-500">{WITHHELD[i.withheld] ?? 'withheld'}</span>
                : i.value === '' ? <span className="italic text-slate-400">empty</span> : i.value}
              {i.truncated && <span className="text-amber-700"> … cut</span>}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export default function ApprovalReviewPanel({ r }: { r: ApprovalRequest }) {
  const review = r.review;
  if (!review) {
    if (!r.review_requires_role) return null;
    return (
      <div className="mt-1 text-[10px] text-slate-500">
        What this runs is visible to approvers ({r.review_requires_role}).
      </div>
    );
  }
  const routing = ROUTING[review.model_access.mode];
  const target = targetLine(review);
  const image = gatewayImage(review);
  return (
    <div className="mt-1.5 space-y-1">
      {target && <div className="text-[11px] text-slate-700 break-all">{target}</div>}
      {routing && (
        <span className={`inline-block text-[10px] font-semibold px-1.5 py-0.5 rounded border ${routing.cls}`}>{routing.label}</span>
      )}
      {review.warnings.map((w) => (
        <div key={w} role="note" className="text-[11px] text-amber-900 bg-amber-50 border border-amber-200 rounded px-2 py-1 max-w-xl">{w}</div>
      ))}
      <details className="max-w-xl open:min-w-72">
        <summary className="cursor-pointer text-[11px] text-indigo-700 hover:underline">Review what this runs</summary>
        <div className="mt-1 border border-slate-200 rounded-lg bg-slate-50 p-2.5 text-[11px] text-slate-700">
          <div className="font-semibold text-slate-800">{review.title}</div>
          <div className="break-all">Source: {source(review)}</div>
          {review.model_access.mode === 'llm-gateway' && (
            <div className="break-all">Gateway: {review.model_access.endpoint} (deployment {review.model_access.gateway_deployment_id})</div>
          )}
          {image && <div className="break-all">Gateway image: <span className="font-mono">{image}</span> (built from sources {review.gateway_image?.source_tag})</div>}
          <div className="break-all">Revision: <span className="font-mono">{review.revision}</span></div>
          <Items title="Deployment" items={review.target ?? []} />
          <Items title="Request" items={review.fields} />
          <Items title="Parameters" items={review.parameters} />
          <Items title="Platform values this uses" items={review.platform} />
          {review.write_only_inputs.length > 0 && (
            <div className="mt-2">Secret inputs the requester supplies when it runs: <span className="font-mono">{review.write_only_inputs.join(', ')}</span></div>
          )}
          {review.not_shown.length > 0 && (
            <div className="mt-2">In the request but not shown here: <span className="font-mono">{review.not_shown.join(', ')}</span></div>
          )}
        </div>
      </details>
    </div>
  );
}
