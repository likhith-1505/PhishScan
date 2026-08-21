"use client";

import { Check, Copy } from "lucide-react";
import { useCopyToClipboard } from "@/hooks/use-copy-to-clipboard";
import { cn } from "@/lib/utils";

interface CopyButtonProps {
  value: string;
  /** What's being copied, for the accessible name — e.g. "domain", "investigation ID". Rendered as "Copy {label}" / "{label} copied". */
  label: string;
  className?: string;
  size?: "xs" | "sm";
}

/**
 * The one copy-to-clipboard affordance used everywhere a technical value
 * (domain, IP, ASN, certificate ID, investigation ID, ...) is shown —
 * icon-only, with a real visible tooltip (not just an `aria-label`) and a
 * genuine success state (an icon swap, not a toast) that clears itself
 * after `useCopyToClipboard`'s reset window. Never placed on a value that
 * isn't real, copyable data.
 */
export function CopyButton({ value, label, className, size = "xs" }: CopyButtonProps) {
  const { copied, copy } = useCopyToClipboard();

  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        e.preventDefault();
        void copy(value);
      }}
      title={copied ? `${label} copied` : `Copy ${label}`}
      aria-label={copied ? `${label} copied` : `Copy ${label}`}
      className={cn(
        "inline-flex shrink-0 items-center justify-center rounded text-muted-foreground outline-none transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50",
        size === "xs" ? "size-5" : "size-6",
        copied && "text-emerald-600 dark:text-emerald-400",
        className,
      )}
    >
      {copied ? (
        <Check className={cn(size === "xs" ? "size-3" : "size-3.5")} aria-hidden />
      ) : (
        <Copy className={cn(size === "xs" ? "size-3" : "size-3.5")} aria-hidden />
      )}
    </button>
  );
}
