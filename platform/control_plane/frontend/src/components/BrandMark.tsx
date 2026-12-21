import { BRAND } from '../brand';

/** Text monogram; not an official corporate logo asset. */
export default function BrandMark({ className = 'w-8 h-8' }: { className?: string }) {
  return (
    <span aria-label={BRAND.company} className={`${className} shrink-0 rounded-lg bg-blue-600 text-white inline-flex items-center justify-center text-xs font-bold tracking-tight`}>
      CK
    </span>
  );
}
