/**
 * Secure F5 + F1 UI: the approver sees what runs, and App Factory says why it cannot deploy.
 * Rendered in plain node (see test_policy_evidence_panel_rendered.test.ts for why).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';

import { appFactoryApi } from '../api/client';
import AppFactory from '../components/AppFactory';
import AppFactoryDeployNotice from '../components/AppFactoryDeployNotice';
import ApprovalReviewPanel from '../components/approvals/ApprovalReviewPanel';
import { reviewPromptLines } from '../components/approvals/approvalReviewText';
import type { ApprovalRequest, ApprovalReview } from '../components/approvals/api';

const REVIEW: ApprovalReview = {
  operation: 'foundry_git', title: 'Deploy a Foundry use case from Git', revision: 'rev-abc',
  source: { kind: 'git-commit', repository: 'agents', branch: 'main', commit: 'c0ffee01'.repeat(5) },
  model_access: { mode: 'llm-gateway', gateway_deployment_id: 'gw-1', endpoint: 'https://gateway.example.com' },
  fields: [{ name: 'deployment_name', value: 'kyc-1' }],
  parameters: [{ name: 'tenant', value: 'visible-marker' }, { name: 'api_token', withheld: 'sensitive' },
    { name: 'note', value: 'long', truncated: true }, { name: 'blank', value: '' }],
  platform: [{ name: 'vpc_id', value: 'vpc-1' }], omitted: 0, target: [], gateway_image: {},
  write_only_inputs: ['master_key'], not_shown: ['surprise'], warnings: [],
};
const row = (over: Partial<ApprovalRequest>) => ({ request_id: 'cmd-1', ...over }) as ApprovalRequest;
const html = (over: Partial<ApprovalRequest>) => renderToStaticMarkup(createElement(ApprovalReviewPanel, { r: row(over) }));

describe('F5: the approval review', () => {
  it('shows commit, parameters, routing, platform values and what is missing', () => {
    const out = html({ review: REVIEW });
    for (const text of [REVIEW.source.commit!, 'agents', 'visible-marker', 'Model calls: LLM gateway', 'https://gateway.example.com',
      'gw-1', 'rev-abc', 'vpc-1', 'kyc-1', 'master_key', 'surprise', 'withheld: looks like a credential', 'cut', 'empty']) {
      expect(out, text).toContain(text);
    }
  });

  it('calls out direct Bedrock outside the collapsed details, and in the confirm prompt', () => {
    const warning = 'This agent will call Bedrock directly.';
    const review: ApprovalReview = { ...REVIEW, model_access: { mode: 'direct-bedrock' }, warnings: [warning] };
    const visible = html({ review }).split('<details')[0];
    expect(visible).toContain('direct Bedrock, no gateway');
    expect(visible).toContain(warning);
    expect(reviewPromptLines(row({ review }))).toContain('direct Bedrock, no gateway');
    expect(reviewPromptLines(row({ review }))).toContain(warning);
  });

  it('shows the image a gateway runs, whole, in the details and in the confirm prompt', () => {
    const digest = `sha256:${'1234567890ab'.repeat(5)}cdef`;
    const review: ApprovalReview = { ...REVIEW, gateway_image: { repository: 'overlay', digest, source_tag: 'v1-ck-1' } };
    expect(html({ review })).toContain(`overlay@${digest}`);
    expect(html({ review })).toContain('v1-ck-1');
    expect(reviewPromptLines(row({ review }))).toContain(`Gateway image: overlay@${digest}`);
    expect(html({ review: REVIEW })).not.toContain('Gateway image');
    expect(reviewPromptLines(row({ review: REVIEW }))).not.toContain('Gateway image');
  });

  it('shows what a destroy removes, where, and the data loss, outside the details and in the prompt', () => {
    const warning = 'Its S3 buckets are emptied first, with every version of every object. It cannot be undone.';
    const review: ApprovalReview = {
      ...REVIEW, operation: 'destroy', title: 'Destroy an existing deployment', fields: [], parameters: [], platform: [],
      source: { kind: 'existing-deployment', deployment_id: 'dep-1' }, model_access: { mode: 'not-applicable' }, warnings: [warning],
      target: [{ name: 'deployment_name', value: 'kyc-eu' }, { name: 'template_id', value: 'foundry-kyc' },
        { name: 'aws_region', value: 'eu-west-1' }, { name: 'target_account_id', value: '********9012' }],
    };
    const [visible, details] = html({ review }).split('<details');
    const prompt = reviewPromptLines(row({ review }));
    for (const text of ['kyc-eu, foundry-kyc, eu-west-1', warning]) {
      expect(visible).toContain(text);
      expect(prompt).toContain(text);
    }
    for (const text of ['dep-1', '********9012', 'target_account_id']) expect(details).toContain(text);
  });

  it('flags an unrecorded route, and never invents one', () => {
    expect(html({ review: { ...REVIEW, model_access: { mode: 'not-recorded' } } }).split('<details')[0]).toContain('not recorded');
    expect(html({ review: { ...REVIEW, model_access: { mode: 'not-applicable' } } })).not.toContain('Model calls');
  });

  it('stays readable in a narrow table cell and in the dark theme', () => {
    const out = html({ review: REVIEW });
    // The dark theme remaps `bg-slate-50` but not its opacity variants, which stay near-white
    // under light text.
    expect(out).not.toMatch(/bg-slate-50\/\d/);
    // A fixed-width name column leaves the value a few characters wide in the request column.
    expect(out).not.toContain('grid-cols-');
    expect(out).toContain('open:min-w-72');
  });

  it('tells someone who cannot vote who can see it, and stays silent on other rows', () => {
    expect(html({ review_requires_role: 'ADMIN' })).toContain('visible to approvers (ADMIN)');
    expect(html({})).toBe('');
  });

  it('renders markup in a value as text', () => {
    expect(html({ review: { ...REVIEW, parameters: [{ name: 'x', value: '<img src=x onerror=alert(1)>' }] } })).not.toContain('<img');
  });

  it('is wired into the queue row and the confirm prompts', () => {
    const queue = readFileSync(join(__dirname, '../components/approvals/ApprovalQueueLanding.tsx'), 'utf8');
    expect(queue).toContain('<ApprovalReviewPanel r={r} />');
    expect(queue).toContain('${reviewPromptLines(r)}');
    expect(queue).toContain('of them have warnings');
  });
});

describe('F1: App Factory deployment is off', () => {
  it('says so before a submission is made, with no promise to deploy', () => {
    const out = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(AppFactory)));
    expect(out).toContain('Deployment is not available');
    expect(out).not.toContain('deploy it to AWS automatically');
  });

  it("shows the server's reason", () => {
    expect(renderToStaticMarkup(createElement(AppFactoryDeployNotice, { deploy: { available: false, reason: 'server says why' } })))
      .toContain('server says why');
  });

  it('has no client call that could start a deploy', () => {
    expect(Object.keys(appFactoryApi).sort()).toEqual(['get', 'list', 'submit']);
  });
});
