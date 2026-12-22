/**
 * T02 / SEC-01: the Secure vendor consoles (LiteLLM, Langfuse) are no longer embedded on a
 * shared admin session, and the vendor-admin handoff is ADMIN-only and audience-scoped.
 *
 * Two halves:
 *   1. lib/fsiAppLink.ts behaviour: the generic FSI app handoff is unchanged (no audience,
 *      falls back to the raw URL), while openVendorAdminConsole asks for an admin audience
 *      and opens NOTHING when the backend refuses it.
 *   2. Source gates on the two mounted pages: no iframe, no generic handoff, the console
 *      button exists only behind the admin check, and no master key leaves the browser.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { codeOnly } from './sourceText';

vi.mock('amazon-cognito-identity-js', () => ({
  CognitoUserPool: class {
    getCurrentUser() {
      return {
        getSession: (cb: (e: null, s: unknown) => void) =>
          cb(null, { getIdToken: () => ({ getJwtToken: () => 'id-token' }) }),
      };
    }
  },
}));

describe('fsiAppLink handoffs', () => {
  const opened: unknown[][] = [];
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.stubEnv('VITE_COGNITO_USER_POOL_ID', 'us-east-1_test');
    vi.stubEnv('VITE_COGNITO_CLIENT_ID', 'client');
    vi.stubEnv('VITE_API_URL', 'https://api.example');
    opened.length = 0;
    vi.stubGlobal('window', { open: (...a: unknown[]) => { opened.push(a); return null; } });
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it('keeps the generic FSI app handoff unchanged (no audience, raw-URL fallback)', async () => {
    const { openFsiApp } = await import('../lib/fsiAppLink');
    fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ token: 'generic' }) });
    await openFsiApp('https://app.example/');
    expect(fetchMock.mock.calls[0][1].body).toBeUndefined();
    expect(opened[0][0]).toBe('https://app.example/?ava_token=generic');

    fetchMock.mockResolvedValueOnce({ ok: false, json: async () => ({}) });
    await openFsiApp('https://app.example/');
    expect(opened[1][0]).toBe('https://app.example/');
  });

  it('asks for the admin audience and opens the vendor console only when minted', async () => {
    const { openVendorAdminConsole } = await import('../lib/fsiAppLink');
    fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ token: 'admin-aud' }) });
    expect(await openVendorAdminConsole('https://gw.example/ui/', 'litellm-admin')).toBe(true);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ audience: 'litellm-admin' });
    expect(opened[0][0]).toBe('https://gw.example/ui/?ava_token=admin-aud');
    expect(opened[0][2]).toContain('noopener');
  });

  it('opens nothing when the backend refuses a viewer/operator', async () => {
    const { openVendorAdminConsole } = await import('../lib/fsiAppLink');
    fetchMock.mockResolvedValueOnce({ ok: false, status: 403, json: async () => ({}) });
    expect(await openVendorAdminConsole('https://lf.example/', 'langfuse-admin')).toBe(false);
    expect(opened).toEqual([]);
  });
});

describe('Secure vendor pages', () => {
  const COMPONENTS = join(__dirname, '..', 'components');
  const pages = {
    'LLMGateway.tsx': 'litellm-admin',
    'Observability.tsx': 'langfuse-admin',
  } as const;

  for (const [file, audience] of Object.entries(pages)) {
    const src = () => codeOnly(readFileSync(join(COMPONENTS, file), 'utf8'));

    it(`${file} embeds no vendor console and uses no generic handoff`, () => {
      expect(src()).not.toMatch(/<iframe/);
      expect(src()).not.toMatch(/withAvaToken|openFsiApp/);
    });

    it(`${file} offers the console only behind the admin check, with its own audience`, () => {
      expect(src()).toContain(`openVendorAdminConsole(`);
      expect(src()).toContain(`'${audience}'`);
      expect(src()).toMatch(/\{isAdmin && \(\s*<button/);
      expect(src()).toMatch(/roleLevel >= ROLE\.ADMIN/);
    });
  }

  it('the LLM Gateway deploy form sends no master key from the browser', () => {
    const src = codeOnly(readFileSync(join(COMPONENTS, 'LLMGateway.tsx'), 'utf8'));
    expect(src).not.toMatch(/master_key/);
    expect(src).not.toMatch(/getRandomValues|clipboard/);
  });
});
