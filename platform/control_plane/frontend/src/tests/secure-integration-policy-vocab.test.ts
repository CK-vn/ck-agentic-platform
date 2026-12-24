/**
 * The Secure integration registry's approval actions must be authorable from the policy form:
 * the `integration` kind, its discover/verify/reconcile verbs, a label that says what each does,
 * and a scope hint that states the fail-closed default. The ordered match against the backend's
 * lists is gated in backend/tests/test_approval_policy_vocabulary.py.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

import {
  ACTION_VERB_LABELS,
  APPROVAL_POLICY_REFERENCE_FALLBACK,
  REQUEST_RESOURCE_KINDS,
  actionVerbLabel,
  kindScopeHint,
} from '../components/approvals/api';

const VERBS = ['discover', 'verify', 'reconcile'];
const LANDING = readFileSync(join(process.cwd(), 'src/components/approvals/ApprovalPoliciesLanding.tsx'), 'utf8')
  .replace(/\/\*[\s\S]*?\*\//g, '')
  .replace(/^\s*\/\/.*$/gm, '');

describe('integration approval policy vocabulary (offline fallback)', () => {
  it('offers the integration kind and each registry verb, wildcard last', () => {
    const { resource_kinds: kinds, action_verbs: verbs } = APPROVAL_POLICY_REFERENCE_FALLBACK;
    expect(kinds).toContain('integration');
    expect(kinds[kinds.length - 1]).toBe('*');
    for (const v of VERBS) expect(verbs).toContain(v);
    expect(verbs[verbs.length - 1]).toBe('*');
  });

  it('a request can be about an integration, but not about the wildcard', () => {
    expect(REQUEST_RESOURCE_KINDS).toContain('integration');
    expect(REQUEST_RESOURCE_KINDS).not.toContain('*');
  });
});

describe('labels and scope hint', () => {
  it('each registry verb has a descriptive label and the bare verb stays the option value', () => {
    for (const v of VERBS) {
      expect(ACTION_VERB_LABELS[v]).toBeTruthy();
      expect(actionVerbLabel(v)).toContain(v);
      expect(actionVerbLabel(v).length).toBeGreaterThan(v.length);
    }
    expect(actionVerbLabel('deploy')).toBe('deploy');
    expect(actionVerbLabel('*')).toBe('*');
  });

  it('the integration hint names both resource ids and the fail-closed default', () => {
    const hint = kindScopeHint('integration') ?? '';
    expect(hint).toContain('integration-registry');
    expect(hint).toContain('sec-');
    expect(hint).toMatch(/require ADMIN approval/);
    expect(hint).not.toMatch(/auto-approved by default/i);
  });

  it('other kinds get no hint', () => {
    for (const k of ['application', 'model', 'identity', '*']) expect(kindScopeHint(k)).toBeNull();
  });

  it('the form renders the labels and the hint for the selected kind', () => {
    expect(LANDING).toContain('actionVerbLabel(a)');
    expect(LANDING).toContain('<option key={a} value={a}>');
    expect(LANDING).toContain('kindScopeHint(resourceKind)');
    expect(LANDING).toContain('data-testid="kind-scope-hint"');
  });
});

describe('gateway key and guardrail vocabulary (offline fallback)', () => {
  it('offers both kinds and the key verbs, each labelled, with a fail-closed hint', () => {
    const { resource_kinds: kinds, action_verbs: verbs } = APPROVAL_POLICY_REFERENCE_FALLBACK;
    for (const k of ['llm_gateway_key', 'guardrail']) {
      expect(kinds).toContain(k);
      expect(REQUEST_RESOURCE_KINDS).toContain(k);
      expect(kindScopeHint(k) ?? '').toMatch(/require ADMIN approval/);
    }
    for (const v of ['create', 'revoke', 'rotate']) {
      expect(verbs).toContain(v);
      expect(actionVerbLabel(v).length).toBeGreaterThan(v.length);
    }
    for (const v of ['register', 'update', 'invoke']) expect(verbs).toContain(v);
    expect(kinds[kinds.length - 1]).toBe('*');
    expect(verbs[verbs.length - 1]).toBe('*');
  });
});
