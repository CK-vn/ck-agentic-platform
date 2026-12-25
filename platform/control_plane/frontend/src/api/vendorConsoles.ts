/** Deployed vendor admin consoles and whether each one's gate accepts this platform's sign-in (ADMIN). */
import client from './client';
import type { VendorAdminAudience } from '../lib/fsiAppLink';

export type ConsoleKind = 'litellm' | 'langfuse';
export type ConsoleState = 'ready' | 'gate_outdated' | 'unreachable' | 'not_configured';

export interface VendorConsole {
  deployment_id: string;
  deployment_name: string;
  region: string;
  kind: ConsoleKind;
  audience: VendorAdminAudience;
  url: string;
  state: ConsoleState;
  reason: string;
}

export const vendorConsolesApi = {
  /** The server asks every gate, so this takes a moment. */
  list: async (): Promise<VendorConsole[]> => (await client.get('/api/v1/fsi/vendor-consoles')).data.items,
};
