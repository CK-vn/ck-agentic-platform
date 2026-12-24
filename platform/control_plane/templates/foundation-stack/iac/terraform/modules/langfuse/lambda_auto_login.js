'use strict';

const crypto = require('crypto');

// Langfuse viewer-request edge gate (Lambda@Edge).
//
// It used to sign every browser in as the shared init admin (email/password baked into
// this file) and inject that NextAuth session. That auto-login is gone: the shared admin
// credential is no longer a template input here, and no session is created at the edge.
// What remains is an admin-audience gate: only a handoff token minted by the AVA backend
// for an ADMIN with aud="langfuse-admin" opens the Langfuse login page, where the admin
// signs in personally (Cognito SSO or their own Langfuse account).
//
// The file and function keep their old names so the Lambda@Edge resource is updated in
// place rather than replaced.

// HMAC key for this console alone (the control plane's edge_signing.tf, audience langfuse-admin)
// and AVA UI URL to redirect unauth'd browsers to. Empty signing_secret disables the gate
// (Langfuse's own login still applies; nothing is auto-signed-in).
const AVA_SIGNING_SECRET = ${jsonencode(signing_secret)};
const AVA_LOGIN_URL = ${jsonencode(login_url)};
const REQUIRED_AUDIENCE = 'langfuse-admin';

// ============================================================================
// AVA FSI SSO gate — HMAC verification of handoff tokens from AVA backend
// ============================================================================
// The AVA backend RS256-verifies the caller's Cognito id_token, then mints
// a short-lived HMAC-signed handoff token (POST /api/v1/fsi/sign-app-token).
// This gate verifies the same HMAC before allowing browser traffic through.
// Agent OTEL traffic to /api/public/* is bypassed — Langfuse's own API-key
// auth guards that surface.

// Node's `Buffer.equal`-style timing-safe comparison of the sig strings.
function constantTimeEquals(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function avaUnauthorized(reason) {
  return {
    status: '302',
    statusDescription: 'Found',
    headers: {
      'location': [{ key: 'Location', value: AVA_LOGIN_URL || '/' }],
      'x-ava-auth-fail': [{ key: 'X-Ava-Auth-Fail', value: reason }],
    },
  };
}

// Verify an HMAC-signed handoff token. Throws on failure.
function avaVerifyToken(token) {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('malformed');
  const signingInput = parts[0] + '.' + parts[1];
  const expected = crypto.createHmac('sha256', AVA_SIGNING_SECRET)
    .update(signingInput).digest('base64url');
  if (!constantTimeEquals(expected, parts[2])) throw new Error('bad_sig');
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
  const now = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp < now) throw new Error('expired');
  if (payload.aud !== REQUIRED_AUDIENCE) throw new Error('wrong_audience');
}

// Read cookie value by name from CloudFront viewer-request headers.
function getCookieValue(headers, name) {
  if (!headers.cookie) return null;
  for (const c of headers.cookie) {
    const parts = c.value.split(';');
    for (const p of parts) {
      const eq = p.indexOf('=');
      if (eq === -1) continue;
      if (p.substring(0, eq).trim() === name) {
        return p.substring(eq + 1).trim();
      }
    }
  }
  return null;
}

// Extract ?ava_token=... from the request querystring.
function getAvaTokenParam(request) {
  const qs = request.querystring || '';
  for (const kv of qs.split('&')) {
    const eq = kv.indexOf('=');
    if (eq === -1) continue;
    if (kv.substring(0, eq) === 'ava_token') {
      return decodeURIComponent(kv.substring(eq + 1));
    }
  }
  return null;
}

// Strip ava_token from a querystring, preserving other params.
function stripAvaToken(qs) {
  return (qs || '').split('&').filter(function (kv) {
    return kv && !kv.startsWith('ava_token=');
  }).join('&');
}

// Path prefixes that must bypass the SSO gate — agent OTEL + health probes.
// Langfuse enforces API-key auth on these on its own; adding a browser gate
// here would break every FSI Foundry agent's tracing.
function isAvaBypassPath(uri) {
  return uri.startsWith('/api/public/') ||
         uri.startsWith('/api/ingestion') ||
         uri === '/api/health';
}

// Server-to-server bypass. The AVA control plane's LangfuseProvisioningService
// (backend/src/services/langfuse_provisioning.py) needs to hit /api/auth/* and
// /api/trpc/* to create per-app projects and mint per-app API keys at deploy
// time. Those paths are otherwise gated (they aren't the public OTEL ingest
// surface). We accept them ONLY when the caller proves possession of the
// shared HMAC secret via a signed X-Ava-S2s header of the form:
//
//   X-Ava-S2s: <unix_timestamp>.<hex(hmac-sha256(secret, timestamp + ':' + uri))>
//
// The timestamp bounds replay to a 5-minute window. Anyone without the secret
// (i.e. anyone on the internet) cannot forge a valid header. Only backend code
// holding this console's key can; the builds of FSI apps have another one.
function verifyS2sHeader(request) {
  const h = request.headers['x-ava-s2s'];
  if (!h || !h[0] || !h[0].value) return false;
  const parts = h[0].value.split('.');
  if (parts.length !== 2) return false;
  const ts = parseInt(parts[0], 10);
  if (!ts || isNaN(ts)) return false;
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - ts) > 300) return false;    // 5-minute replay window
  const expected = crypto
    .createHmac('sha256', AVA_SIGNING_SECRET)
    .update(parts[0] + ':' + request.uri)
    .digest('hex');
  return constantTimeEquals(expected, parts[1]);
}

// AVA SSO gate — returns null if the request should continue, or a response object to short-circuit.
// When AVA_SIGNING_SECRET is empty, the gate is disabled entirely (opt-in).
function avaSsoGate(request) {
  if (!AVA_SIGNING_SECRET) return null;                    // gate disabled
  if (isAvaBypassPath(request.uri)) return null;            // agent traffic
  if (verifyS2sHeader(request)) return null;                // AVA backend provisioning

  // 1. Bootstrap: ?ava_token=<blob> — verify, set cookie, 302 to strip.
  const paramToken = getAvaTokenParam(request);
  if (paramToken) {
    try { avaVerifyToken(paramToken); }
    catch (e) { return avaUnauthorized('bootstrap_' + e.message); }
    const cleanQs = stripAvaToken(request.querystring);
    const cleanUri = request.uri + (cleanQs ? '?' + cleanQs : '');
    // Cookie must be SameSite=None to survive iframe embedding in AVA UI.
    return {
      status: '302',
      statusDescription: 'Found',
      headers: {
        'location': [{ key: 'Location', value: cleanUri }],
        'set-cookie': [{
          key: 'Set-Cookie',
          value: 'ava_session=' + paramToken + '; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=3600',
        }, {
          // Expire any shared init-admin session the old auto-login pushed to this
          // browser. NEXTAUTH_SECRET rotation is still the real cutoff for copies.
          key: 'Set-Cookie',
          value: '__Secure-next-auth.session-token=; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=0',
        }],
      },
    };
  }

  // 2. Normal: ava_session cookie must be present and valid.
  const cookieToken = getCookieValue(request.headers, 'ava_session');
  if (!cookieToken) return avaUnauthorized('no_ava_session');
  try { avaVerifyToken(cookieToken); }
  catch (e) { return avaUnauthorized(e.message); }
  return null;  // AVA admin-authenticated; Langfuse's own login takes over
}

exports.handler = async (event) => {
  const request = event.Records[0].cf.request;
  const gateResponse = avaSsoGate(request);
  if (gateResponse) return gateResponse;
  return request;
};

// Exported for offline tests only; Lambda@Edge uses `handler`.
exports._test = { avaVerifyToken, avaSsoGate };
