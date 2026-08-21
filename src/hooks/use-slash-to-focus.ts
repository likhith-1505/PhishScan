import { useEffect } from "react";
import type { RefObject } from "react";

/**
 * Pressing "/" focuses the given search input — the same shortcut GitHub,
 * Linear, and most search-first tools already use, so it costs nothing to
 * learn. Never fires while the user is already typing in another field (so
 * a literal "/" in a URL or search term still works), and never fires with
 * a modifier held (so browser/OS shortcuts using "/" are undisturbed).
 */
export function useSlashToFocus(ref: RefObject<HTMLInputElement | null>) {
  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || target?.isContentEditable) return;

      event.preventDefault();
      ref.current?.focus();
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [ref]);
}
