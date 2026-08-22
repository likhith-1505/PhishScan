import { useMounted } from "@/hooks/use-mounted";

function detectMac(): boolean {
  if (typeof navigator === "undefined") return false;
  // `navigator.userAgentData.platform` is the modern replacement, but isn't
  // implemented everywhere yet; `platform` is deprecated but still the most
  // broadly-supported synchronous signal, so this checks both.
  const uaData = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData;
  const platform = uaData?.platform ?? navigator.platform ?? navigator.userAgent;
  return /mac|iphone|ipad|ipod/i.test(platform);
}

/**
 * Whether this is a Mac, for the one thing that actually differs in this
 * app's UI: showing "⌘" vs "Ctrl" on shortcut badges. Resolves to `false`
 * (the Ctrl/Windows/Linux label) during SSR and the client's first paint —
 * same `useMounted` hydration gate `ThemeToggle`/`PreferencesProvider`
 * already use — so there's never a hydration mismatch, just a possible
 * one-frame label flip on a Mac.
 */
export function useIsMac(): boolean {
  const mounted = useMounted();
  return mounted && detectMac();
}
