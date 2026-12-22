import { Link, useLocation } from "react-router-dom";
import { BookOpen, ChevronRight } from "lucide-react";
import { BRAND } from "../brand";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

import ThemeSelector from "./ThemeSelector";

export default function Header() {
  const { pathname } = useLocation();
  const section =
    pathname.split("/").filter(Boolean)[0]?.replaceAll("-", " ") || "Overview";
  return (
    <header className="sticky top-0 z-10 flex h-16 shrink-0 items-center justify-between gap-3 border-b border-border bg-background/95 px-5 backdrop-blur md:px-8">
      <div className="flex min-w-0 items-center gap-2 text-sm">
        <span className="hidden text-muted-foreground sm:inline">
          {BRAND.edition}
        </span>
        <ChevronRight className="hidden size-3.5 text-muted-foreground sm:block" />
        <span className="truncate font-medium capitalize">{section}</span>
      </div>
      <div className="flex items-center gap-3">
        <ThemeSelector />
        <Badge
          variant="outline"
          className="hidden bg-card text-muted-foreground sm:inline-flex"
        >
          {BRAND.releaseStage}
        </Badge>
        <Button
          variant="ghost"
          size="sm"
          nativeButton={false}
          render={<Link to="/docs" />}
        >
          <BookOpen className="size-4" />
          <span className="hidden md:inline">Documentation</span>
        </Button>
      </div>
    </header>
  );
}
