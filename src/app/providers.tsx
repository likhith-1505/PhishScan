"use client";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ThemeProvider } from "next-themes";
import { MotionConfig } from "framer-motion";
import { useState } from "react";
import { PreferencesProvider } from "@/hooks/use-preferences";
import { CommandRegistryProvider } from "@/hooks/use-command-registry";
import { GlobalCommands } from "@/components/command-palette/global-commands";
import { GlobalShortcuts } from "@/components/command-palette/global-shortcuts";
import { CommandPalette } from "@/components/command-palette/command-palette";
import { ShortcutsHelpDialog } from "@/components/command-palette/shortcuts-help-dialog";

export function Providers({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 30_000,
            retry: 1,
          },
        },
      }),
  );

  return (
    // Dark is the primary design anchor — a premium analyst workspace by
    // default — but this only sets the *first-visit* default. A system
    // preference or an explicit toggle (ThemeToggle, or Settings → General)
    // always wins after that.
    <ThemeProvider attribute="class" defaultTheme="dark" enableSystem disableTransitionOnChange>
      <QueryClientProvider client={queryClient}>
        {/* "user" — every framer-motion animation in the app respects the
            OS-level prefers-reduced-motion setting automatically, the same
            one the plain-CSS rule in globals.css already respects for
            Tailwind's own transitions/animations. */}
        <MotionConfig reducedMotion="user">
          <PreferencesProvider>
            <CommandRegistryProvider>
              <GlobalCommands />
              <GlobalShortcuts />
              <CommandPalette />
              <ShortcutsHelpDialog />
              {children}
            </CommandRegistryProvider>
          </PreferencesProvider>
        </MotionConfig>
      </QueryClientProvider>
    </ThemeProvider>
  );
}
