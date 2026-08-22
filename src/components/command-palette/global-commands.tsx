"use client";

import { useMemo } from "react";
import { useRouter } from "next/navigation";
import { useRegisterCommands } from "@/hooks/use-command-registry";

/**
 * The commands that are always available, everywhere in the app — pure
 * navigation, so there's never a state in which they can't execute.
 * Mounted once near the root (see `providers.tsx`) so they're registered
 * for the whole session. The five `go-*` ids are exactly what the "G then
 * I/R/T/S/A" chord in `global-shortcuts.tsx` maps its second keystroke to;
 * everything else that's genuinely conditional (the graph's controls, the
 * URL input's own focus command, the Report tab's Generate/View/Download)
 * is registered by the component that actually owns it — see
 * `use-command-registry.tsx`.
 */
export function GlobalCommands() {
  const router = useRouter();

  const commands = useMemo(
    () => [
      {
        id: "new-investigation",
        label: "New investigation",
        group: "Investigation",
        shortcut: "N",
        keywords: ["investigate", "url", "start"],
        run: () => router.push("/investigate"),
      },
      {
        id: "go-investigate",
        label: "Go to Investigate",
        group: "Navigation",
        shortcut: "G I",
        keywords: ["investigate", "home"],
        run: () => router.push("/investigate"),
      },
      {
        id: "investigation-history",
        label: "Investigation history",
        group: "Navigation",
        keywords: ["history", "past", "investigations"],
        run: () => router.push("/investigate#history"),
      },
      {
        id: "go-reports",
        label: "Go to Reports",
        group: "Navigation",
        shortcut: "G R",
        keywords: ["report", "library", "pdf"],
        run: () => router.push("/reports"),
      },
      {
        id: "go-intelligence",
        label: "Go to Intelligence",
        group: "Navigation",
        shortcut: "G T",
        keywords: ["intelligence", "threat"],
        run: () => router.push("/intelligence"),
      },
      {
        id: "go-settings",
        label: "Go to Settings",
        group: "Navigation",
        shortcut: "G S",
        keywords: ["preferences", "config"],
        run: () => router.push("/settings"),
      },
      {
        id: "go-about",
        label: "Go to About",
        group: "Navigation",
        shortcut: "G A",
        keywords: ["about", "version"],
        run: () => router.push("/about"),
      },
    ],
    [router],
  );

  useRegisterCommands("global", commands);
  return null;
}
