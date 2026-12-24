import type { Template } from '../../types';

/** Why the server will refuse to deploy this template, before a form is filled in for nothing.
 *  The text is the server's own, so it cannot disagree with the refusal. */
export default function DeployRefusalNotice({ refusal }: { refusal: Template['deploy_refusal'] }) {
  if (!refusal) return null;
  return (
    <div role="alert" className="card bg-amber-50/60 border-amber-200/70">
      <h3 className="text-sm font-semibold text-amber-900 mb-1">This template cannot be deployed from here</h3>
      <p className="text-sm text-amber-800">{refusal.message}</p>
    </div>
  );
}
