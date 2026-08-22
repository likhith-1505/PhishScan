import { useCallback, useRef, useState } from "react";

/**
 * The one place `navigator.clipboard`/`execCommand` actually gets called —
 * `useCopyToClipboard` (for a component with its own visible "copied" state,
 * e.g. `CopyButton`) and anything that just needs to copy a value with no
 * inline UI of its own (the Quick Actions menu, the `Cmd/Ctrl+Shift+C`
 * shortcut) both call this rather than each re-implementing the same
 * `navigator.clipboard` + non-secure-context fallback.
 */
export async function copyToClipboard(value: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // fall through to the execCommand fallback below
  }

  // Fallback for non-secure contexts / older browsers.
  const textarea = document.createElement("textarea");
  textarea.value = value;
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  let succeeded = false;
  try {
    succeeded = document.execCommand("copy");
  } catch {
    succeeded = false;
  }
  document.body.removeChild(textarea);
  return succeeded;
}

/**
 * A small, dependency-free "copy this value" hook with its own `copied`
 * state — for a component that shows its own inline confirmation (e.g.
 * `CopyButton`'s icon swap). `copied` flips back to `false` after a short
 * window so callers never manage their own timer.
 */
export function useCopyToClipboard(resetMs = 1500) {
  const [copied, setCopied] = useState(false);
  const timeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const copy = useCallback(
    async (value: string) => {
      const succeeded = await copyToClipboard(value);
      if (succeeded) {
        setCopied(true);
        if (timeoutRef.current) clearTimeout(timeoutRef.current);
        timeoutRef.current = setTimeout(() => setCopied(false), resetMs);
      }
      return succeeded;
    },
    [resetMs],
  );

  return { copied, copy };
}
