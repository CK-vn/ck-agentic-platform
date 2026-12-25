/**
 * B3: links that come from a build's `outputs` are untrusted. Only a plain https URL is
 * opened, in a tab that cannot reach back into the console.
 *
 * `window` and `fetch` are mocks: this checks what the helpers ask a browser to do, not a
 * real browser. The server applies the same rule (backend/tests/test_secure_output_links.py).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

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

const federate = vi.fn();
vi.mock('../api/client', () => ({ frontierAgentsApi: { federate: (...a: unknown[]) => federate(...a) } }));

const HOSTILE = [
  'javascript:alert(document.cookie)',
  'JaVaScRiPt:alert(1)',
  '  javascript:alert(1)',
  'java\tscript:alert(1)',
  '\u0001javascript:alert(1)',
  'data:text/html,<script>alert(1)</script>',
  'vbscript:msgbox(1)',
  'file:///etc/passwd',
  'blob:https://console.example/0',
  'http://app.example/',
  '//app.example/',
  '/relative/path',
  'app.example',
  'https:app.example',
  'https://',
  'https:///app.example',
  'https://user:secret@app.example/',
  'https://app.example@evil.example/',
  'https://@app.example/',
  'https://app.exa mple/',
  'https://app.example\\@evil.example/',
  'https://app.example/\r\nSet-Cookie:x',
  'https://app.example/\u202egnp.exe',
  'https://app.example:99999/',
];

interface Tab { location: { href: string }; opener: unknown; closed: boolean; close: () => void }

describe('build output links (mocked browser)', () => {
  const opened: unknown[][] = [];
  const tabs: Tab[] = [];
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.stubEnv('VITE_COGNITO_USER_POOL_ID', 'us-east-1_test');
    vi.stubEnv('VITE_COGNITO_CLIENT_ID', 'client');
    vi.stubEnv('VITE_API_URL', 'https://api.example');
    opened.length = 0;
    tabs.length = 0;
    federate.mockReset();
    vi.stubGlobal('window', {
      open: (...a: unknown[]) => {
        opened.push(a);
        const tab: Tab = { location: { href: String(a[0]) }, opener: 'console', closed: false, close() { this.closed = true; } };
        tabs.push(tab);
        return tab;
      },
    });
    fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ token: 't k' }) });
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it.each(HOSTILE)('opens nothing and mints no token for %j', async (url) => {
    const { openFsiApp, openVendorAdminConsole } = await import('../lib/fsiAppLink');
    const { openOperatorApp } = await import('../lib/operatorAppLauncher');
    federate.mockRejectedValue(new Error('down'));

    await openFsiApp(url);
    expect(await openVendorAdminConsole(url, 'langfuse-admin')).toBe('bad_url');
    await openOperatorApp('aws-devops', url);

    expect(opened).toEqual([]);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(federate).not.toHaveBeenCalled();
  });

  it.each(HOSTILE)('the shared rule refuses %j', async (url) => {
    const { safeHttpsUrl } = await import('../lib/safeUrl');
    expect(safeHttpsUrl(url)).toBeNull();
  });

  it('opens a valid app with the handoff token, keeping its query and fragment', async () => {
    const { openFsiApp } = await import('../lib/fsiAppLink');
    await openFsiApp('https://app.example/p?a=x%20y#section');
    expect(opened).toEqual([['https://app.example/p?a=x%20y&ava_token=t%20k#section', '_blank', 'noopener,noreferrer']]);
  });

  it('opens a valid app without a token in an isolated tab', async () => {
    const { openFsiApp } = await import('../lib/fsiAppLink');
    fetchMock.mockResolvedValue({ ok: false, json: async () => ({}) });
    await openFsiApp('https://app.example:8443/claims');
    expect(opened).toEqual([['https://app.example:8443/claims', '_blank', 'noopener,noreferrer']]);
  });

  it('never navigates the operator tab to an unsafe url from the server', async () => {
    const { openOperatorApp } = await import('../lib/operatorAppLauncher');
    federate.mockResolvedValue({ signin_url: 'https://signin.aws.amazon.com/federation?x', operator_app_url: 'javascript:alert(1)' });

    await openOperatorApp('aws-devops', 'https://operator.example/home');

    expect(tabs.map((t) => t.location.href)).toEqual(['about:blank', 'https://signin.aws.amazon.com/federation?x']);
    expect(tabs[0].closed).toBe(true);
  });

  it('detaches both operator tabs from the console before they leave it', async () => {
    const { openOperatorApp } = await import('../lib/operatorAppLauncher');
    federate.mockResolvedValue({ signin_url: 'https://signin.aws.amazon.com/federation?x', operator_app_url: 'https://operator.example/home' });

    await openOperatorApp('aws-devops', 'https://operator.example/home');

    expect(tabs.map((t) => [t.location.href, t.opener])).toEqual([
      ['https://operator.example/home', null],
      ['https://signin.aws.amazon.com/federation?x', null],
    ]);
  });
});
