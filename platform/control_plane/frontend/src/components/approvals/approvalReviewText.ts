import type { ApprovalRequest } from './api';

export const ROUTING: Record<string, { label: string; cls: string }> = {
  'llm-gateway': { label: 'Model calls: LLM gateway', cls: 'bg-emerald-50 text-emerald-800 border-emerald-200' },
  'direct-bedrock': { label: 'Model calls: direct Bedrock, no gateway', cls: 'bg-red-50 text-red-800 border-red-300' },
  'not-recorded': { label: 'Model calls: not recorded', cls: 'bg-red-50 text-red-800 border-red-300' },
  'template-defined': { label: 'Model calls: set by the template', cls: 'bg-slate-50 text-slate-700 border-slate-200' },
};

/** The lines an approver must have seen, for the confirm prompt. */
export function reviewPromptLines(r: ApprovalRequest): string {
  const review = r.review;
  if (!review) return r.review_requires_role ? `\nNot reviewed: only ${r.review_requires_role} can see what this deploys.` : '';
  const routing = ROUTING[review.model_access.mode]?.label;
  return ['', review.title, routing, ...review.warnings.map((w) => `Warning: ${w}`)].filter((l) => l !== undefined).join('\n');
}
