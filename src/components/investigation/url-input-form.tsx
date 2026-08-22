"use client";

import { ArrowRight, Search } from "lucide-react";
import { FormEvent, useId, useMemo, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { InlineSpinner } from "@/components/common/loading-state";
import { parseInvestigationUrl } from "@/lib/validation";
import { cn } from "@/lib/utils";
import { useRegisterCommands } from "@/hooks/use-command-registry";

interface UrlInputFormProps {
  onSubmit: (url: string) => void;
  isLoading?: boolean;
  defaultValue?: string;
  variant?: "hero" | "compact";
  /** "dark" renders against a dark backdrop (e.g. the homepage hero) without relying on a global theme toggle. */
  tone?: "light" | "dark";
  className?: string;
  /** Focuses the field as soon as it mounts — Settings → General's "Auto-focus the URL field". */
  autoFocus?: boolean;
  /** Called with the field's current value on blur — how Settings → General's "Remember last input" persists what was typed without writing on every keystroke. */
  onBlurValue?: (value: string) => void;
}

/**
 * The single URL submission form used on both the landing page and the
 * /investigate page, so validation and copy stay in one place.
 */
export function UrlInputForm({
  onSubmit,
  isLoading,
  defaultValue = "",
  variant = "hero",
  tone = "light",
  className,
  autoFocus = false,
  onBlurValue,
}: UrlInputFormProps) {
  const [value, setValue] = useState(defaultValue);
  const [error, setError] = useState<string | null>(null);
  const [focused, setFocused] = useState(false);
  const inputId = useId();
  const errorId = useId();
  const dark = tone === "dark";
  const isHero = variant === "hero";
  const inputRef = useRef<HTMLInputElement>(null);

  // Registered while this form is mounted — see the command palette's
  // "Focus URL input" entry and the doc comment on `useRegisterCommands`.
  // Only one `UrlInputForm` is ever mounted on `/investigate` at a time
  // (the workspace's, or the post-submission compact one), so there's
  // never a race over which instance the command should focus.
  const commands = useMemo(
    () => [
      {
        id: "focus-url-input",
        label: "Focus URL input",
        group: "Investigation",
        // Deliberately no `shortcut` here — "/" is already handled per-page
        // by `useSlashToFocus` (it may need to focus a *different* field,
        // e.g. the history search box on the same page as this form — see
        // `investigation-workspace.tsx`), and giving this command its own
        // single-character binding would make two systems race for the
        // same key. This stays command-palette-only.
        run: () => inputRef.current?.focus(),
      },
    ],
    [],
  );
  useRegisterCommands("url-input-form", commands);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const result = parseInvestigationUrl(value);
    if (!result.success) {
      setError(result.error);
      return;
    }
    setError(null);
    onSubmit(result.url);
  }

  return (
    <form onSubmit={handleSubmit} className={cn("w-full", className)} noValidate>
      <label
        htmlFor={inputId}
        className={cn(isHero ? "text-sm font-medium" : "sr-only", dark ? "text-zinc-300" : "text-foreground")}
      >
        Paste a URL to investigate
      </label>

      <div
        className={cn(
          isHero
            ? cn(
                "mt-2.5 flex flex-col gap-1.5 rounded-md p-1.5 transition-shadow duration-150 sm:flex-row sm:items-center sm:gap-1.5",
                dark
                  ? cn(
                      "border border-white/10 bg-white/[0.04] shadow-[inset_0_1px_0_0_rgba(255,255,255,0.05)]",
                      focused && "border-brand/50 ring-2 ring-brand/25",
                    )
                  : cn("border border-border bg-muted/40 shadow-sm", focused && "border-brand/40 ring-2 ring-brand/15"),
              )
            : "flex flex-col gap-2 sm:flex-row sm:gap-2",
        )}
      >
        <div className="relative flex-1">
          <Search
            className={cn(
              "pointer-events-none absolute top-1/2 left-3.5 size-4 -translate-y-1/2",
              dark ? "text-zinc-500" : "text-muted-foreground",
            )}
            aria-hidden
          />
          <Input
            id={inputId}
            ref={inputRef}
            type="text"
            inputMode="url"
            autoComplete="off"
            autoCapitalize="off"
            autoCorrect="off"
            spellCheck={false}
            autoFocus={autoFocus}
            placeholder="https://example.com/login"
            value={value}
            onChange={(event) => setValue(event.target.value)}
            onFocus={() => setFocused(true)}
            onBlur={() => {
              setFocused(false);
              onBlurValue?.(value);
            }}
            aria-invalid={Boolean(error)}
            aria-describedby={error ? errorId : undefined}
            className={cn(
              "pl-10 font-mono text-sm",
              isHero ? "h-11 border-0 bg-transparent shadow-none focus-visible:ring-0" : "h-10",
              dark && "text-zinc-50 placeholder:text-zinc-500",
              dark && !isHero &&
                "border-white/15 bg-white/5 focus-visible:border-white/30 focus-visible:ring-white/10",
            )}
          />
        </div>
        <Button
          type="submit"
          disabled={isLoading}
          size={isHero ? "lg" : "default"}
          className={cn("gap-1.5 sm:w-auto", isHero && "shadow-none")}
        >
          {isLoading ? (
            <>
              <InlineSpinner />
              Investigating…
            </>
          ) : (
            <>
              Investigate
              <ArrowRight className="size-4" aria-hidden />
            </>
          )}
        </Button>
      </div>
      {error ? (
        <p
          id={errorId}
          role="alert"
          className={cn("mt-2 text-sm", dark ? "text-red-400" : "text-red-600 dark:text-red-400")}
        >
          {error}
        </p>
      ) : null}
    </form>
  );
}
