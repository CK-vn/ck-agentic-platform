/** What the vendor console rows say. */
import type { ConsoleKind, VendorConsole } from '../../api/vendorConsoles';
import type { ConsoleOutcome } from '../../lib/fsiAppLink';

export const VENDOR: Record<ConsoleKind, string> = { litellm: 'LiteLLM', langfuse: 'Langfuse' };

/** What the state means and what to do about it. */
export function consoleText(c: Pick<VendorConsole, 'kind' | 'state' | 'reason'>): string {
  const vendor = VENDOR[c.kind];
  switch (c.state) {
    case 'ready':
      return `Opens ${vendor}'s own login page in a new tab. Sign in there with your own ${vendor} account. If you have none, someone who administers ${vendor} must create it.`;
    case 'gate_outdated':
      return c.reason === 'no_gate'
        ? 'This deployment has no working CK sign-in gate in front of the console. Redeploy it to add the gate.'
        : 'The sign-in gate of this deployment is out of date. It would send you back to the CK home page. Redeploy it to update the gate.';
    case 'not_configured':
      return `The platform has no signing key of its own for ${vendor}. Add the key to the platform's configuration and release the backend.`;
    case 'unreachable':
      return c.reason === 'url_not_allowed'
        ? 'The console address recorded for this deployment is missing or not one the platform trusts. Check the deployment outputs.'
        : `The console did not answer (${c.reason.replace(/_/g, ' ')}). Check that the deployment is running, then check again.`;
    default:
      return 'The state of this console is not known, so it is not opened.';
  }
}

/** Why a click opened nothing. */
export const OUTCOME_TEXT: Record<Exclude<ConsoleOutcome, 'opened'>, string> = {
  bad_url: 'The console address is not a valid https address. Nothing was opened.',
  no_session: 'Your sign-in to this platform could not be read. Sign in again, then retry.',
  not_admin: 'The server refused: opening this console needs the admin role.',
  not_configured: 'The platform has no signing key of its own for this console. An administrator must add it.',
  unavailable: 'The platform could not prepare the sign-in. Nothing was opened. Try again.',
};

/** `ready` is about the login page only, so the page says what it does not show. */
export const NOT_SHOWN: Record<ConsoleKind, string> = {
  litellm: 'Being able to open it does not show that the gateway can serve requests.',
  langfuse: 'Being able to open it does not show that tracing works or that a use case has its own project.',
};
