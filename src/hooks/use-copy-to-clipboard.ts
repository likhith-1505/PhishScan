import { useCallback, useRef, useState } from "react";

/**
 * A small, dependency-free "copy this value" hook — `navigator.clipboard`
 * where available, falling back to a hidden-textarea `execCommand` copy for
 * non-secure contexts (clipboard API requires HTTPS/localhost) rather than
 * silently failing. `copied` flips back to `false` after a short window so
 * callers can show a real "Copied" confirmation without managing their own
 * timer.
 */
export function useCopyToClipboard(resetMs = 1500) {
  const [copied, setCopied] = useState(false);
  const timeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const copy = useCallback(
    async (value: string) => {
      let succeeded = false;
      try {
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(value);
          succeeded = true;
        }
      } catch {
        succeeded = false;
      }

      if (!succeeded) {
        // Fallback for non-secure contexts / older browsers.
        const textarea = document.createElement("textarea");
        textarea.value = value;
        textarea.style.position = "fixed";
        textarea.style.opacity = "0";
        document.body.appendChild(textarea);
        textarea.select();
        try {
          succeeded = document.execCommand("copy");
        } catch {
          succeeded = false;
        }
        document.body.removeChild(textarea);
      }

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
