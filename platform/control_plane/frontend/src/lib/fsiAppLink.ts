// AVA -> FSI Foundry app SSO handoff.
// Asks the AVA backend to mint a short-lived HMAC-signed handoff token
// (backend RS256-verifies the caller's Cognito id_token first), then opens
// the FSI app URL with ?ava_token=<blob>. The app's CloudFront edge
// verifies the HMAC, sets an ava_session cookie, and 302s to strip the
// token from the URL. No user re-login required.

import { CognitoUserPool } from 'amazon-cognito-identity-js';

import { openExternal, safeHttpsUrl } from './safeUrl';

async function currentCognitoIdToken(): Promise<string | null> {
  const poolId = import.meta.env.VITE_COGNITO_USER_POOL_ID as string | undefined;
  const clientId = import.meta.env.VITE_COGNITO_CLIENT_ID as string | undefined;
  if (!poolId || !clientId) return null;

  const pool = new CognitoUserPool({ UserPoolId: poolId, ClientId: clientId });
  const user = pool.getCurrentUser();
  if (!user) return null;

  return new Promise<string | null>((resolve) => {
    user.getSession((_err: Error | null, session: unknown) => {
      const s = session as { getIdToken?: () => { getJwtToken: () => string } } | null;
      resolve(s?.getIdToken?.().getJwtToken() ?? null);
    });
  });
}

/**
 * Audiences the backend mints. `fsi-app` is the generic FSI Foundry handoff (VIEWER+).
 * The vendor admin audiences are ADMIN-only and only open the edge gate in front of the
 * vendor's OWN login page: no shared admin session is created anywhere.
 */
export type VendorAdminAudience = 'litellm-admin' | 'langfuse-admin';

/** What happened to a click on a vendor console. Only `opened` opened a tab. */
export type ConsoleOutcome = 'opened' | 'bad_url' | 'no_session' | 'not_admin' | 'not_configured' | 'unavailable';

type Handoff = { token: string } | { token: null; why: Exclude<ConsoleOutcome, 'opened' | 'bad_url'> };

async function fetchHandoffToken(audience?: VendorAdminAudience): Promise<Handoff> {
  const idToken = await currentCognitoIdToken();
  if (!idToken) return { token: null, why: 'no_session' };

  const apiBase = (import.meta.env.VITE_API_URL as string | undefined) ?? '';
  try {
    const resp = await fetch(`${apiBase}/api/v1/fsi/sign-app-token`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${idToken}`,
        'Content-Type': 'application/json',
      },
      body: audience ? JSON.stringify({ audience }) : undefined,
    });
    if (!resp.ok) {
      const why = ({ 401: 'no_session', 403: 'not_admin', 503: 'not_configured' } as const)[resp.status as 401 | 403 | 503];
      return { token: null, why: why ?? 'unavailable' };
    }
    const body = await resp.json();
    return body.token ? { token: body.token } : { token: null, why: 'unavailable' };
  } catch {
    return { token: null, why: 'unavailable' };
  }
}

/** `url` with the handoff token added, leaving its own query and fragment as they are. */
function withToken(url: string, token: string): string {
  const u = new URL(url);
  u.search = `${u.search ? `${u.search}&` : '?'}ava_token=${encodeURIComponent(token)}`;
  return u.href;
}

/**
 * Open an FSI Foundry app URL with an SSO handoff token appended.
 * Falls back to opening the URL unmodified if:
 *  - Cognito isn't configured (dev mode)
 *  - No active AVA session
 *  - Backend didn't mint a token (endpoint disabled or errored)
 * In the fallback case, the app's CloudFront edge will 302 to the AVA
 * login page if edge auth is enforced.
 *
 * The URL is a build output: anything but plain https opens nothing and mints no token.
 */
export async function openFsiApp(url: string | undefined | null): Promise<void> {
  const safe = safeHttpsUrl(url);
  if (!safe) return;

  const { token } = await fetchHandoffToken();
  openExternal(token ? withToken(safe, token) : safe);
}

/**
 * Open a Secure vendor admin console (LiteLLM / Langfuse) in a new tab for an ADMIN.
 *
 * Unlike openFsiApp this never falls back to the bare URL and never embeds: if the
 * backend refuses the admin-audience token it opens nothing and says why. Past the edge
 * gate the admin signs in to the vendor console personally.
 *
 * `opened` means that a tab was opened, not that the console's gate accepted the token: that
 * redirect is on another site and cannot be read here. Check the console's state first
 * (`api/vendorConsoles.ts`).
 */
export async function openVendorAdminConsole(
  url: string | undefined | null,
  audience: VendorAdminAudience,
): Promise<ConsoleOutcome> {
  const safe = safeHttpsUrl(url);
  if (!safe) return 'bad_url';
  const handoff = await fetchHandoffToken(audience);
  if (handoff.token === null) return handoff.why;
  openExternal(withToken(safe, handoff.token));
  return 'opened';
}
