"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { motion } from "framer-motion";
import { Plus, Settings } from "lucide-react";
import { Logo } from "@/components/brand/logo";
import { Button } from "@/components/ui/button";
import { ThemeToggle } from "@/components/layout/theme-toggle";
import { SystemStatus } from "@/components/layout/system-status";
import { cn } from "@/lib/utils";

const NAV_LINKS = [
  { href: "/investigate", label: "Investigate" },
  { href: "/reports", label: "Reports" },
  { href: "/intelligence", label: "Intelligence" },
] as const;

/**
 * The application shell's top chrome — a floating rail rather than a page
 * header. It detaches from the viewport edge, sits on its own elevation
 * with a blurred backdrop, and carries the system status readout.
 *
 * The active-section indicator is a single shared `layoutId` element, so
 * moving between sections slides it rather than cross-fading two separate
 * underlines. Framer Motion drops the animation automatically under
 * `prefers-reduced-motion`.
 */
export function Header() {
  const pathname = usePathname();

  return (
    <header className="sticky top-0 z-40 px-3 pt-3 sm:px-4 sm:pt-4">
      <div className="mx-auto w-full max-w-[88rem]">
        <div className="surface-lit elevation-2 flex h-14 items-center justify-between gap-3 rounded-xl border border-border bg-surface-1/80 px-3 backdrop-blur-md sm:px-4">
          <Link
            href="/"
            className="flex shrink-0 items-center gap-2 rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring/60"
          >
            <Logo showLockup />
          </Link>

          <nav aria-label="Primary" className="hidden items-center gap-0.5 md:flex">
            {NAV_LINKS.map((link) => {
              const isActive = pathname === link.href || pathname.startsWith(`${link.href}/`);
              return (
                <Link
                  key={link.href}
                  href={link.href}
                  aria-current={isActive ? "page" : undefined}
                  className={cn(
                    "relative rounded-md px-3 py-1.5 text-[13px] font-medium outline-none transition-colors duration-150 focus-visible:ring-2 focus-visible:ring-ring/60",
                    isActive ? "text-foreground" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {/* Hover illumination sits behind the label and is kept
                      well below the active pill's weight. */}
                  {!isActive ? (
                    <span
                      aria-hidden
                      className="absolute inset-0 rounded-md bg-foreground/0 transition-colors duration-150 hover:bg-foreground/[0.04]"
                    />
                  ) : null}
                  {isActive ? (
                    <motion.span
                      layoutId="nav-active"
                      aria-hidden
                      className="absolute inset-0 rounded-md border border-border-strong bg-surface-2"
                      transition={{ type: "spring", stiffness: 420, damping: 34 }}
                    />
                  ) : null}
                  <span className="relative">{link.label}</span>
                </Link>
              );
            })}
          </nav>

          <div className="flex shrink-0 items-center gap-1">
            <SystemStatus className="mr-1 hidden lg:flex" />
            <Button asChild variant="ghost" size="icon-sm" aria-label="Settings">
              <Link href="/settings" aria-current={pathname === "/settings" ? "page" : undefined}>
                <Settings className="size-4" aria-hidden />
              </Link>
            </Button>
            <ThemeToggle />
            <Button asChild size="sm" className="ml-1 gap-1.5">
              <Link href="/investigate">
                <Plus className="size-3.5" aria-hidden />
                <span className="hidden sm:inline">New Investigation</span>
                <span className="sm:hidden">New</span>
              </Link>
            </Button>
          </div>
        </div>

        <nav
          aria-label="Primary mobile"
          className="surface-lit elevation-1 mt-2 flex items-center gap-1 overflow-x-auto rounded-lg border border-border bg-surface-1/70 p-1 backdrop-blur-md md:hidden"
        >
          {NAV_LINKS.map((link) => {
            const isActive = pathname === link.href || pathname.startsWith(`${link.href}/`);
            return (
              <Link
                key={link.href}
                href={link.href}
                aria-current={isActive ? "page" : undefined}
                className={cn(
                  "relative rounded-md px-3 py-1.5 text-[13px] font-medium whitespace-nowrap outline-none focus-visible:ring-2 focus-visible:ring-ring/60",
                  isActive ? "text-foreground" : "text-muted-foreground",
                )}
              >
                {isActive ? (
                  <motion.span
                    layoutId="nav-active-mobile"
                    aria-hidden
                    className="absolute inset-0 rounded-md border border-border-strong bg-surface-2"
                    transition={{ type: "spring", stiffness: 420, damping: 34 }}
                  />
                ) : null}
                <span className="relative">{link.label}</span>
              </Link>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
