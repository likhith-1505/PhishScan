"use client";

import { useMemo } from "react";
import { ShortcutBadge } from "@/components/common/shortcut-badge";
import { useCommandRegistry } from "@/hooks/use-command-registry";
import { NAVIGATION_SHORTCUTS } from "@/lib/keyboard-shortcuts";

/**
 * Groups every currently-registered command that has a shortcut, plus the
 * fixed list/graph cursor-navigation keys, by where each applies. Shared by
 * the `?` overlay and Settings → General's disclosure — one rendering, two
 * places it's shown, so they can never silently drift apart (see
 * `lib/keyboard-shortcuts.ts`'s doc comment on why there are exactly two
 * sources at all).
 */
export function ShortcutsList({ query = "" }: { query?: string }) {
  const { commands } = useCommandRegistry();
  const q = query.trim().toLowerCase();

  const groups = useMemo(() => {
    const map = new Map<string, { description: string; keys: string }[]>();
    for (const c of commands) {
      if (!c.shortcut) continue;
      if (q && !c.label.toLowerCase().includes(q) && !c.group.toLowerCase().includes(q) && !c.shortcut.toLowerCase().includes(q)) {
        continue;
      }
      const list = map.get(c.group) ?? [];
      list.push({ description: c.label, keys: c.shortcut });
      map.set(c.group, list);
    }
    for (const s of NAVIGATION_SHORTCUTS) {
      if (q && !s.description.toLowerCase().includes(q) && !s.context.toLowerCase().includes(q) && !s.keys.toLowerCase().includes(q)) {
        continue;
      }
      const list = map.get(s.context) ?? [];
      list.push({ description: s.description, keys: s.keys });
      map.set(s.context, list);
    }
    return [...map.entries()];
  }, [commands, q]);

  if (groups.length === 0) {
    return <p className="py-4 text-center text-sm text-muted-foreground">No matching shortcuts.</p>;
  }

  return (
    <div className="space-y-5">
      {groups.map(([group, rows]) => (
        <div key={group}>
          <p className="text-metadata">{group}</p>
          <div className="mt-2 space-y-1.5">
            {rows.map((row, index) => (
              <div key={`${row.description}-${index}`} className="flex items-center justify-between gap-4 text-sm">
                <span className="text-muted-foreground">{row.description}</span>
                <ShortcutBadge keys={row.keys} className="shrink-0" />
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}
