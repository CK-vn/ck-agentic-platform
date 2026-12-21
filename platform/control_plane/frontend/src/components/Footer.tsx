import { BRAND } from '../brand';

export default function Footer() {
  return (
    <footer className="relative border-t border-border py-6 mt-2">
      <div className="max-w-7xl mx-auto px-6 text-center space-y-2">
        <p className="text-muted-foreground text-xs">{BRAND.company} · {BRAND.edition} · {BRAND.releaseStage}</p>
        <p className="text-muted-foreground text-[11px]">
          Based on the AWS Agentic Value Accelerator.{' '}
          <a className="underline hover:text-slate-600" href={BRAND.upstreamUrl} target="_blank" rel="noreferrer">Upstream project</a>
          {' · '}<a className="underline hover:text-slate-600" href={BRAND.repositoryUrl} target="_blank" rel="noreferrer">CK source</a>
        </p>
      </div>
    </footer>
  );
}
