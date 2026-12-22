import { BRAND } from "../brand";
import { cn } from "@/lib/utils";

export default function BrandMark({
  className,
  compact = false,
}: {
  className?: string;
  compact?: boolean;
}) {
  return (
    <picture className="contents">
      {!compact && (
        <img
          src="/brand/cloud-kinetics-logo-dark.svg"
          alt={BRAND.company}
          className={cn("hidden h-10 w-48 shrink-0 object-contain dark:block", className)}
        />
      )}
      <img
        src={compact ? "/brand/cloud-kinetics-icon.png" : "/brand/cloud-kinetics-logo.svg"}
        alt={BRAND.company}
        className={cn(
          "shrink-0 object-contain",
          compact ? "size-9" : "h-10 w-48 dark:hidden",
          className,
        )}
      />
    </picture>
  );
}
