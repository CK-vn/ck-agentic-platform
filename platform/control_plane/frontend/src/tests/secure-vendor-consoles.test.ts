/** What the vendor console rows show, and which running gateways are missing from the registry. */
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';

import type { PublicIntegration } from '../api/llmGateway';
import type { ConsoleState, VendorConsole } from '../api/vendorConsoles';
import UnregisteredGateways from '../components/secure/UnregisteredGateways';
import { ConsoleRow } from '../components/secure/VendorConsoles';
import { consoleText, NOT_SHOWN } from '../components/secure/vendorConsoleText';
import { unregisteredGateways } from '../components/secure/unregistered';
import type { Deployment } from '../types';

const item = (over: Partial<VendorConsole> = {}): VendorConsole => ({
  deployment_id: 'dep-a', deployment_name: 'gateway-a', region: 'us-east-1', kind: 'litellm', audience: 'litellm-admin',
  url: 'https://one.cloudfront.net/ui/', state: 'ready', reason: 'accepted', ...over,
});
const row = (over: Partial<VendorConsole> = {}, error?: string) => renderToStaticMarkup(
  createElement(MemoryRouter, null, createElement(ConsoleRow, { item: item(over), error, onOpen: () => {} })));

describe('a console row', () => {
  it('can be opened only when the gate accepted our sign-in', () => {
    expect(row()).not.toContain('disabled=""');
    for (const state of ['gate_outdated', 'unreachable', 'not_configured', 'something_new' as ConsoleState]) {
      expect(row({ state: state as ConsoleState }), state).toContain('disabled=""');
    }
  });

  it('says that an old gate would lead to the CK home page, and links to the deployment', () => {
    const html = row({ state: 'gate_outdated', reason: 'other_key' });
    expect(html).toContain('back to the CK home page');
    expect(html).toContain('Redeploy it');
    expect(html).toContain('href="/deployments/dep-a"');
  });

  it('names the vendor login and the person\'s own account, and promises no automatic sign-in', () => {
    for (const kind of ['litellm', 'langfuse'] as const) {
      const text = consoleText({ kind, state: 'ready', reason: 'accepted' });
      expect(text).toMatch(/own login page/);
      expect(text).toMatch(/your own (LiteLLM|Langfuse) account/);
      expect(text).not.toMatch(/SSO|single sign-on|automatic|signed in/i);
    }
  });

  it('does not present an open console as a working gateway, tracing or project', () => {
    expect(NOT_SHOWN.litellm).toMatch(/does not show that the gateway can serve requests/);
    expect(NOT_SHOWN.langfuse).toMatch(/does not show that tracing works or that a use case has its own project/);
  });

  it('shows why a click opened nothing', () => {
    expect(row({}, 'The server refused')).toMatch(/role="alert"[^>]*>The server refused/);
  });
});

const dep = (id: string, over: Partial<Deployment> = {}) => ({
  deployment_id: id, deployment_name: 'llm-gateway', aws_region: 'us-east-1', status: 'deployed',
  outputs: { gateway_endpoint: `https://${id}.cloudfront.net` }, ...over,
}) as unknown as Deployment;
const reg = (gateway_id: string) => ({ gateway_id }) as unknown as PublicIntegration;

describe('running gateways that are not registered', () => {
  it('keeps every one of them, in order, and picks none', () => {
    expect(unregisteredGateways([dep('a'), dep('b')], []).map((d) => d.deployment_id)).toEqual(['a', 'b']);
    expect(unregisteredGateways([dep('a'), dep('b')], [reg('b')]).map((d) => d.deployment_id)).toEqual(['a']);
  });

  it('leaves out a deployment that is gone or never produced a gateway', () => {
    expect(unregisteredGateways([
      dep('a', { status: 'destroyed' as Deployment['status'] }), dep('b', { outputs: {} }), dep('c', { outputs: undefined }),
    ], [])).toEqual([]);
  });

  it('shows both of two gateways and does not call them ready', () => {
    const html = renderToStaticMarkup(createElement(UnregisteredGateways, { gateways: [dep('a'), dep('b')] }));
    expect(html).toContain('2 gateway deployments are not registered');
    expect(html).toContain('>a<');
    expect(html).toContain('>b<');
    expect(html).toContain('does not show whether a gateway can serve requests');
  });
});
