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
    <img
      src={
        compact
          ? "/brand/cloud-kinetics-icon.png"
          : "/brand/cloud-kinetics-logo.svg"
      }
      alt={BRAND.company}
      className={cn(
        "object-contain shrink-0",
        compact ? "size-9" : "h-10 w-48",
        className,
      )}
    />
  );
}
