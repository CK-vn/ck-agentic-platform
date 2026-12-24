import type { ApprovalRequest, ApprovalReview } from './api';

export const ROUTING: Record<string, { label: string; cls: string }> = {
  'llm-gateway': { label: 'Model calls: LLM gateway', cls: 'bg-emerald-50 text-emerald-800 border-emerald-200' },
  'direct-bedrock': { label: 'Model calls: direct Bedrock, no gateway', cls: 'bg-red-50 text-red-800 border-red-300' },
  'not-recorded': { label: 'Model calls: not recorded', cls: 'bg-red-50 text-red-800 border-red-300' },
  'template-defined': { label: 'Model calls: set by the template', cls: 'bg-slate-50 text-slate-700 border-slate-200' },
};

/** The gateway image a request runs, or undefined when it runs none. */
export function gatewayImage(review: ApprovalReview): string | undefined {
  const { repository, digest } = review.gateway_image ?? {};
  return digest ? `${repository}@${digest}` : undefined;
}

/** What a redeploy or destroy acts on, in one line. */
export function targetLine(review: ApprovalReview): string | undefined {
  const at = (name: string) => review.target?.find((i) => i.name === name)?.value;
  const parts = [at('deployment_name'), at('template_id'), at('aws_region')].filter(Boolean);
  return parts.length ? parts.join(', ') : undefined;
}

/** The lines an approver must have seen, for the confirm prompt. */
export function reviewPromptLines(r: ApprovalRequest): string {
  const review = r.review;
  if (!review) return r.review_requires_role ? `\nNot reviewed: only ${r.review_requires_role} can see what this runs.` : '';
  const routing = ROUTING[review.model_access.mode]?.label;
  const target = targetLine(review);
  const image = gatewayImage(review);
  return ['', review.title, target && `Deployment: ${target}`, image && `Gateway image: ${image}`, routing, ...review.warnings.map((w) => `Warning: ${w}`)].filter((l) => l !== undefined).join('\n');
}
