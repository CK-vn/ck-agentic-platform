/**
 * One guardrail has two IDs, and the screens must not mix them:
 *  - the template ID (a UUID) is this platform's record; every CK route takes this one;
 *  - the Bedrock guardrail ID (short, lowercase) is AWS's own.
 * And it has versions: DRAFT, which can change at any time, and published numbers, which cannot.
 */
import type { VersionRow } from '../../api/guardrailTools';

export interface GuardrailIdentity {
  template_id: string;
  name: string;
  guardrail_id?: string | null;
  guardrail_version?: string | null;
}

const NUMBER = /^[1-9]\d{0,7}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const isVersionNumber = (v: string | null | undefined): v is string => NUMBER.test(v ?? '');
export const looksLikeTemplateId = (v: string): boolean => UUID.test(v.trim());

/** Published versions AWS lists as usable, newest first. */
export function readyVersions(rows: readonly VersionRow[]): VersionRow[] {
  return rows.filter((v) => isVersionNumber(v.version) && (v.status ?? 'READY') === 'READY')
    .sort((a, b) => Number(b.version) - Number(a.version));
}

/** What the template row records. AWS may hold more: the version list is the full answer. */
export function versionText(t: GuardrailIdentity): string {
  if (!t.guardrail_id) return 'not created in Bedrock yet';
  return isVersionNumber(t.guardrail_version) ? `version ${t.guardrail_version}` : 'DRAFT, no version recorded';
}

/** For a select option: the name first, then both IDs, each with its own label. */
export function optionLabel(t: GuardrailIdentity): string {
  return `${t.name} (${versionText(t)}) · template ${t.template_id} · Bedrock ${t.guardrail_id || 'none'}`;
}

export type Selection<T> =
  | { kind: 'none' }
  | { kind: 'template'; template: T }
  | { kind: 'bedrock_id'; template: T }
  | { kind: 'not_created'; template: T }
  | { kind: 'unknown'; given: string };

/** What a requested ID (from a link) refers to. A Bedrock ID is recognised but never swapped in. */
export function resolveSelection<T extends GuardrailIdentity>(rows: readonly T[], given: string | undefined): Selection<T> {
  if (!given) return { kind: 'none' };
  const own = rows.find((t) => t.template_id === given);
  if (own) return own.guardrail_id ? { kind: 'template', template: own } : { kind: 'not_created', template: own };
  const byBedrock = rows.find((t) => t.guardrail_id === given);
  return byBedrock ? { kind: 'bedrock_id', template: byBedrock } : { kind: 'unknown', given };
}

/** The page with this guardrail's versions and the publish action. */
export const versionsHref = (templateId: string): string =>
  `/secure/guardrails/tools?tool=history&guardrail=${encodeURIComponent(templateId)}`;

/** Why a typed "Bedrock guardrail ID" and version cannot be used, or null. */
export function bedrockReferenceProblem(guardrailId: string, version: string): string | null {
  if (!guardrailId.trim()) return null;
  if (looksLikeTemplateId(guardrailId)) {
    return 'This is a template ID. Enter the Bedrock guardrail ID, shown next to it on My Guardrails.';
  }
  return isVersionNumber(version) ? null : 'Enter a published version number. DRAFT is not accepted; publish a version first.';
}
