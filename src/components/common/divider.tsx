import { cn } from "@/lib/utils";

/** A plain horizontal rule. Kept as a component so the border token and the `separator` role stay consistent everywhere a section break is drawn. */
export function Divider({ className }: { className?: string }) {
  return <div role="separator" className={cn("h-px w-full bg-border", className)} />;
}
