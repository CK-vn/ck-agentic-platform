/**
 * T02 / SEC-01: the Secure vendor consoles (LiteLLM, Langfuse) are no longer embedded on a
 * shared admin session, and the vendor-admin handoff is ADMIN-only and audience-scoped.
 *
 * Two halves:
 *   1. lib/fsiAppLink.ts behaviour: the generic FSI app handoff is unchanged (no audience,
 *      falls back to the raw URL), while openVendorAdminConsole asks for an admin audience
 *      and opens NOTHING when the backend refuses it.
 *   2. Source gates on the two mounted pages: no iframe, no generic handoff, the console
 *      list exists only behind the admin check, and no master key leaves the browser.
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
    expect(await openVendorAdminConsole('https://gw.example/ui/', 'litellm-admin')).toBe('opened');
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ audience: 'litellm-admin' });
    expect(opened[0][0]).toBe('https://gw.example/ui/?ava_token=admin-aud');
    expect(opened[0][2]).toContain('noopener');
  });

  it.each([[401, 'no_session'], [403, 'not_admin'], [503, 'not_configured'], [500, 'unavailable']])(
    'opens nothing when the backend answers %i, and says why', async (status, why) => {
      const { openVendorAdminConsole } = await import('../lib/fsiAppLink');
      fetchMock.mockResolvedValueOnce({ ok: false, status, json: async () => ({}) });
      expect(await openVendorAdminConsole('https://lf.example/', 'langfuse-admin')).toBe(why);
      expect(opened).toEqual([]);
    });

  it('opens nothing when the answer has no token or the network fails', async () => {
    const { openVendorAdminConsole } = await import('../lib/fsiAppLink');
    fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({}) });
    expect(await openVendorAdminConsole('https://lf.example/', 'langfuse-admin')).toBe('unavailable');
    fetchMock.mockRejectedValueOnce(new Error('down'));
    expect(await openVendorAdminConsole('https://lf.example/', 'langfuse-admin')).toBe('unavailable');
    expect(opened).toEqual([]);
  });
});

describe('Secure vendor pages', () => {
  const COMPONENTS = join(__dirname, '..', 'components');
  const pages = {
    'LLMGateway.tsx': 'litellm',
    'Observability.tsx': 'langfuse',
  } as const;

  for (const [file, kind] of Object.entries(pages)) {
    const src = () => codeOnly(readFileSync(join(COMPONENTS, file), 'utf8'));

    it(`${file} embeds no vendor console and uses no generic handoff`, () => {
      expect(src()).not.toMatch(/<iframe/);
      expect(src()).not.toMatch(/withAvaToken|openFsiApp/);
    });

    it(`${file} lists the consoles only behind the admin check, and opens none itself`, () => {
      expect(src()).toContain(`{isAdmin && <VendorConsoles kind="${kind}" />}`);
      expect(src().match(/<VendorConsoles/g)).toHaveLength(1);
      expect(src()).not.toMatch(/openVendorAdminConsole/);
      expect(src()).toMatch(/roleLevel >= ROLE\.ADMIN/);
    });
  }

  it('the console list uses the address and audience of the same row, and never embeds', () => {
    const src = codeOnly(readFileSync(join(COMPONENTS, 'secure', 'VendorConsoles.tsx'), 'utf8'));
    expect(src).toContain('openVendorAdminConsole(c.url, c.audience)');
    expect(src).not.toMatch(/<iframe|withAvaToken|openFsiApp|window\.open|<a /);
  });

  it('the LLM Gateway deploy form sends no master key from the browser', () => {
    const src = codeOnly(readFileSync(join(COMPONENTS, 'LLMGateway.tsx'), 'utf8'));
    expect(src).not.toMatch(/master_key/);
    expect(src).not.toMatch(/getRandomValues|clipboard/);
  });
});
