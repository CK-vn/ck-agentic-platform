/** Why App Factory cannot deploy. The server refuses every deploy path (`secure.app_factory_gate`)
 *  and sends its reason with each submission; the fallback covers the page before one exists. */
export interface AppFactoryDeployState {
  available: boolean;
  code?: string;
  reason?: string;
}

const APP_FACTORY_DEPLOY_OFF =
  'App Factory deployment is turned off: the generated code would be built and deployed before anyone can '
  + 'review it. You can still describe an application and save it. Deployment returns when generated code '
  + 'can be reviewed and approved first.';

export default function AppFactoryDeployNotice({ deploy }: { deploy?: AppFactoryDeployState | null }) {
  return (
    <div role="status" className="p-3 bg-amber-50 border border-amber-200 rounded-lg text-sm text-amber-900 text-left">
      <div className="font-semibold mb-0.5">Deployment is not available</div>
      {deploy?.reason || APP_FACTORY_DEPLOY_OFF}
    </div>
  );
}
