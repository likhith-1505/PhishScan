"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

export interface Command {
  id: string;
  label: string;
  group: string;
  /** Display badge AND, when it's a single character, the literal key the global dispatcher binds it to — see `global-shortcuts.tsx`. Multi-character strings (e.g. "G I") are display-only, resolved by the chord mechanism instead. */
  shortcut?: string;
  /** An additional single-character binding beyond `shortcut` — e.g. the Infrastructure tab keeps its original digit ("3") as a fallback once "G" becomes its primary, more mnemonic shortcut. Display-only in the palette (only the primary `shortcut` is shown as a badge); the dispatcher matches either. */
  altShortcut?: string;
  /** Extra terms the fuzzy filter should also match against. */
  keywords?: string[];
  run: () => void;
}

interface CommandRegistryContextValue {
  commands: Command[];
  /** Registers (or replaces) the set of commands owned by `scopeId`. Call again with a new array whenever availability changes — e.g. an empty array once a command stops being executable. */
  register: (scopeId: string, commands: Command[]) => void;
  unregister: (scopeId: string) => void;
  /** Runs a globally-registered command by id, if (and only if) something has currently registered it — the same guard both the command palette and the N/G/R shortcuts rely on so a shortcut can never fire an action that isn't genuinely available right now. */
  runIfAvailable: (id: string) => boolean;
}

const CommandRegistryContext = createContext<CommandRegistryContextValue | null>(null);

/**
 * A plain scope->commands map, not a general pub/sub system: every
 * component that owns an action (the URL input, the graph canvas, the
 * investigation workflow, the report panel) registers its currently-
 * executable commands under a stable scope id on mount/update and
 * unregisters on unmount. The command palette and the global N/G/R
 * shortcuts both read from the same flattened list, so "is this action
 * available right now" only ever has one source of truth.
 */
export function CommandRegistryProvider({ children }: { children: React.ReactNode }) {
  const [registry, setRegistry] = useState<Map<string, Command[]>>(() => new Map());

  const register = useCallback((scopeId: string, commands: Command[]) => {
    setRegistry((prev) => {
      const next = new Map(prev);
      next.set(scopeId, commands);
      return next;
    });
  }, []);

  const unregister = useCallback((scopeId: string) => {
    setRegistry((prev) => {
      if (!prev.has(scopeId)) return prev;
      const next = new Map(prev);
      next.delete(scopeId);
      return next;
    });
  }, []);

  const commands = useMemo(() => Array.from(registry.values()).flat(), [registry]);

  const runIfAvailable = useCallback(
    (id: string) => {
      for (const scoped of registry.values()) {
        const match = scoped.find((c) => c.id === id);
        if (match) {
          match.run();
          return true;
        }
      }
      return false;
    },
    [registry],
  );

  const value = useMemo<CommandRegistryContextValue>(
    () => ({ commands, register, unregister, runIfAvailable }),
    [commands, register, unregister, runIfAvailable],
  );

  return <CommandRegistryContext.Provider value={value}>{children}</CommandRegistryContext.Provider>;
}

export function useCommandRegistry(): CommandRegistryContextValue {
  const ctx = useContext(CommandRegistryContext);
  if (!ctx) throw new Error("useCommandRegistry must be used within a CommandRegistryProvider");
  return ctx;
}

/**
 * Registers a scoped list of commands for as long as the calling component
 * is mounted with a non-empty list, replacing it whenever `commands`
 * changes identity, and unregistering on unmount. Callers should memoize
 * `commands` (e.g. `useMemo`) so this doesn't re-register on every render.
 */
export function useRegisterCommands(scopeId: string, commands: Command[]): void {
  const { register, unregister } = useCommandRegistry();
  useEffect(() => {
    register(scopeId, commands);
    return () => unregister(scopeId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scopeId, commands]);
}
