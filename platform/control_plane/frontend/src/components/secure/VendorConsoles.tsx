/**
 * VendorConsoles: open LiteLLM's or Langfuse's own website, for an administrator.
 *
 * These are not CK screens. Each deployment has its own row and its own state, and a button works
 * only when the server found that the console's gate accepts our sign-in. Otherwise the gate would
 * send the person back to the CK home page with no explanation. The page that uses this renders it
 * for administrators only, and the server checks the role again.
 */
import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { toolErrorMessage } from '../../api/guardrailTools';
import { vendorConsolesApi, type ConsoleKind, type VendorConsole } from '../../api/vendorConsoles';
import { openVendorAdminConsole } from '../../lib/fsiAppLink';
import { consoleText, NOT_SHOWN, OUTCOME_TEXT, VENDOR } from './vendorConsoleText';

export function ConsoleRow({ item, onOpen, error }: { item: VendorConsole; onOpen: () => void; error?: string }) {
  const ready = item.state === 'ready';
  return (
    <li className="py-3 flex items-start justify-between gap-4" data-testid="vendor-console" data-state={item.state}>
      <div className="min-w-0 text-sm">
        <p className="font-medium text-slate-900">{item.deployment_name} <span className="font-normal text-slate-500">({item.region})</span></p>
        <p className="font-mono text-xs text-slate-500 break-all">{item.url || 'no valid address'}</p>
        <p className={`text-xs mt-1 ${ready ? 'text-slate-600' : 'text-amber-900'}`}>
          {consoleText(item)}{' '}
          {!ready && <Link to={`/deployments/${encodeURIComponent(item.deployment_id)}`} className="underline">Open the deployment</Link>}
        </p>
        {error && <p role="alert" className="text-xs text-red-700 mt-1">{error}</p>}
      </div>
      <button type="button" onClick={onOpen} disabled={!ready}
        className="px-4 py-2 bg-slate-800 hover:bg-slate-900 disabled:opacity-50 text-white text-sm font-medium rounded-lg flex-shrink-0">
        Open {VENDOR[item.kind]} login
      </button>
    </li>
  );
}

export default function VendorConsoles({ kind }: { kind: ConsoleKind }) {
  const [items, setItems] = useState<VendorConsole[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [reads, setReads] = useState(0);
  const vendor = VENDOR[kind];

  useEffect(() => {
    let live = true;
    vendorConsolesApi.list().then(
      (all) => { if (live) { setItems(all.filter((c) => c.kind === kind)); setListError(null); } },
      (e) => { if (live) { setItems(null); setListError(toolErrorMessage(e)); } });
    return () => { live = false; };
  }, [kind, reads]);

  const open = async (c: VendorConsole) => {
    const outcome = await openVendorAdminConsole(c.url, c.audience);
    setErrors((prev) => ({ ...prev, [c.deployment_id]: outcome === 'opened' ? '' : OUTCOME_TEXT[outcome] }));
  };
  const again = () => { setItems(null); setListError(null); setErrors({}); setReads((n) => n + 1); };

  return (
    <section className="card border-slate-200" data-testid="vendor-consoles">
      <h2 className="text-base font-semibold text-slate-900">{vendor} admin website</h2>
      <p className="text-sm text-slate-500">
        This is {vendor}'s own website, not a CK screen, and it has its own accounts. {NOT_SHOWN[kind]}
      </p>
      {items === null && !listError && <p className="text-sm text-slate-500 mt-2">Checking each console…</p>}
      {listError && <p role="alert" className="text-sm text-red-700 mt-2">The consoles could not be checked: {listError}</p>}
      {items?.length === 0 && <p className="text-sm text-slate-600 mt-2">No deployment here has a {vendor} console.</p>}
      {items && items.length > 0 && (
        <ul className="divide-y divide-slate-100">
          {items.map((c) => <ConsoleRow key={c.deployment_id} item={c} error={errors[c.deployment_id]} onOpen={() => open(c)} />)}
        </ul>
      )}
      {(items || listError) && <button type="button" onClick={again} className="mt-2 text-sm text-blue-700 underline">Check again</button>}
    </section>
  );
}
