"use client";

import { useMemo } from "react";
import { useRouter } from "next/navigation";
import { useRegisterCommands } from "@/hooks/use-command-registry";

/**
 * The four commands that are always available, everywhere in the app —
 * pure navigation, so there's never a state in which they can't execute.
 * Mounted once near the root (see `providers.tsx`) so they're registered
 * for the whole session; every other command palette entry is registered
 * by the component that actually owns the action (the URL input, the
 * graph canvas, the investigation workflow, the report panel) and only
 * appears while that action is genuinely available — see
 * `use-command-registry.tsx`.
 */
export function GlobalCommands() {
  const router = useRouter();

  const commands = useMemo(
    () => [
      {
        id: "new-investigation",
        label: "New investigation",
        group: "Navigate",
        shortcut: "N",
        keywords: ["investigate", "url", "start"],
        run: () => router.push("/investigate"),
      },
      {
        id: "investigation-history",
        label: "Investigation history",
        group: "Navigate",
        keywords: ["history", "past", "investigations"],
        run: () => router.push("/investigate#history"),
      },
      {
        id: "reports",
        label: "Reports",
        group: "Navigate",
        keywords: ["report", "library", "pdf"],
        run: () => router.push("/reports"),
      },
      {
        id: "settings",
        label: "Settings",
        group: "Navigate",
        keywords: ["preferences", "config"],
        run: () => router.push("/settings"),
      },
    ],
    [router],
  );

  useRegisterCommands("global", commands);
  return null;
}
