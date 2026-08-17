import Link from "next/link";
import { Logo } from "@/components/brand/logo";
import { Container } from "@/components/layout/container";

export function Footer() {
  return (
    <footer className="border-t border-border">
      <Container className="flex flex-col items-start justify-between gap-4 py-7 sm:flex-row sm:items-center">
        <div className="flex items-center gap-4">
          <Logo showLockup />
          <span className="hidden text-sm text-muted-foreground sm:inline">
            Infrastructure intelligence for suspicious URLs.
          </span>
        </div>
        <nav aria-label="Footer" className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm text-muted-foreground">
          <Link href="/investigate" className="transition-colors hover:text-foreground">
            Investigate
          </Link>
          <Link href="/reports" className="transition-colors hover:text-foreground">
            Reports
          </Link>
          <Link href="/intelligence" className="transition-colors hover:text-foreground">
            Intelligence
          </Link>
          <Link href="/about" className="transition-colors hover:text-foreground">
            About
          </Link>
          <span className="font-mono text-xs text-muted-foreground/70">© {new Date().getFullYear()} Lukstack</span>
        </nav>
      </Container>
    </footer>
  );
}
