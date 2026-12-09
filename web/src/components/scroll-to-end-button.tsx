"use client";

import { ArrowDownIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export function ScrollToEndButton({
  visible,
  onClick,
  className,
  label = "Scroll to bottom",
}: {
  visible: boolean;
  onClick: () => void;
  className?: string;
  label?: string;
}) {
  if (!visible) return null;
  return (
    <Button
      type="button"
      size="icon-sm"
      variant="secondary"
      onClick={onClick}
      title={label}
      aria-label={label}
      className={cn(
        "absolute right-4 bottom-4 z-20 rounded-full border shadow-md backdrop-blur-sm",
        className,
      )}
    >
      <ArrowDownIcon className="size-4" />
    </Button>
  );
}
