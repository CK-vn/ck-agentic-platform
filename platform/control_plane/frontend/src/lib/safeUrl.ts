/**
 * The one rule for opening a link that came from a build's outputs: a plain https URL, with
 * no userinfo and no character a URL parser could silently strip or reinterpret.
 * `backend/src/core/safe_url.py` applies the same rule.
 */

// \p{C} = control, format (bidi overrides), unassigned; \p{Z} = every kind of space.
const UNSAFE = /[\p{C}\p{Z}\\]/u;

export function safeHttpsUrl(value: unknown): string | null {
  if (typeof value !== 'string' || value.slice(0, 8).toLowerCase() !== 'https://' || UNSAFE.test(value)) return null;
  const authority = value.slice(8).split(/[/?#]/, 1)[0];
  if (!authority || authority.includes('@')) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.hostname ? url.href : null;
  } catch {
    return null;
  }
}

/** A new tab that gets no handle on the console and no referrer. */
export function openExternal(url: string): void {
  window.open(url, '_blank', 'noopener,noreferrer');
}
