/**
 * Secure N8 UI: a template the build pipeline will not build says so before the form is sent.
 * The text and the decision are the server's (`deploy_refusal`, `secure/build_boundary.py`).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import DeployRefusalNotice from '../components/deployments/DeployRefusalNotice';

const REFUSAL = { code: 'build_not_supported', message: "The platform does not build 'agent-safety' (terraform): <b>why</b>." };
const src = (f: string) => readFileSync(join(__dirname, '..', 'components', f), 'utf8');

describe('N8: unsupported templates', () => {
  it('shows the message of the server as text, and nothing for a template that can be deployed', () => {
    const html = renderToStaticMarkup(createElement(DeployRefusalNotice, { refusal: REFUSAL }));
    expect(html).toContain('role="alert"');
    expect(html).toContain('cannot be deployed from here');
    expect(html).toContain('&lt;b&gt;why&lt;/b&gt;');
    for (const refusal of [null, undefined]) {
      expect(renderToStaticMarkup(createElement(DeployRefusalNotice, { refusal }))).toBe('');
    }
  });

  it('both deploy forms show the notice and disable their button', () => {
    expect(src('DeploymentCreate.tsx')).toMatch(/disabled=\{[^}]*!!selectedTemplate\.deploy_refusal\}/);
    expect(src('RefImplDeployCreate.tsx')).toMatch(/disabled=\{[^}]*!!refusal\}/);
    for (const f of ['DeploymentCreate.tsx', 'RefImplDeployCreate.tsx']) expect(src(f), f).toContain('<DeployRefusalNotice refusal=');
  });

  it('the agent pages say why only Terraform can be chosen, and the catalog offers only that', () => {
    for (const f of ['AwsDevOpsAgent.tsx', 'AwsSecurityAgent.tsx']) {
      expect(src(f), f).toContain('The platform deploys this agent with Terraform only.');
    }
    expect(src('AwsAgentsCatalog.tsx')).not.toMatch(/deploymentPaths: \[[^\]]*(CDK|CloudFormation)/);
  });
});
