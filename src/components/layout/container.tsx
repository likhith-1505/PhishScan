import { cn } from "@/lib/utils";

/**
 * The page measure. Matches the application shell's rail
 * (`layout/header.tsx`) so content and chrome share one edge — an
 * investigation workspace should use the width it has rather than sitting
 * in a narrow document column.
 */
export function Container({ className, children }: { className?: string; children: React.ReactNode }) {
  return <div className={cn("mx-auto w-full max-w-[88rem] px-4 sm:px-6 lg:px-8", className)}>{children}</div>;
}
