import { BRAND } from '../brand';

export default function Footer() {
  return (
    <footer className="relative py-8 mt-12">
      <div className="max-w-7xl mx-auto px-6 text-center space-y-2">
        <p className="text-slate-600 text-sm">{BRAND.company} · {BRAND.edition} · {BRAND.releaseStage}</p>
        <p className="text-slate-400 text-xs">
          Based on the AWS Agentic Value Accelerator.{' '}
          <a className="underline hover:text-slate-600" href={BRAND.upstreamUrl} target="_blank" rel="noreferrer">Upstream project</a>
          {' · '}<a className="underline hover:text-slate-600" href={BRAND.repositoryUrl} target="_blank" rel="noreferrer">CK source</a>
        </p>
      </div>
    </footer>
  );
}
