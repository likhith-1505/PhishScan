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
  className,
  autoFocus = false,
  onBlurValue,
}: UrlInputFormProps) {
  const [value, setValue] = useState(defaultValue);
  const [error, setError] = useState<string | null>(null);
  const [focused, setFocused] = useState(false);
  const inputId = useId();
  const errorId = useId();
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
      <label htmlFor={inputId} className={cn(isHero ? "text-metadata" : "sr-only")}>
        Target URL
      </label>

      {/*
        The hero variant is a command console, not a form field: a raised
        surface carrying a prompt glyph, a monospace entry line and its own
        submit affordance. Focus lights the whole console rather than
        drawing a ring around an inner input.
      */}
      <div
        className={cn(
          isHero
            ? cn(
                "surface-lit mt-2.5 flex flex-col gap-1.5 rounded-lg border bg-surface-1 p-1.5 transition-[border-color,box-shadow] duration-200 sm:flex-row sm:items-center",
                focused
                  ? "border-brand/55 shadow-[0_0_0_1px_var(--brand-muted),0_8px_32px_-12px_var(--brand)]"
                  : "border-border elevation-2 hover:border-border-strong",
              )
            : "flex flex-col gap-2 sm:flex-row sm:gap-2",
        )}
      >
        <div className="relative flex min-w-0 flex-1 items-center">
          {isHero ? (
            <span
              aria-hidden
              className={cn(
                "pointer-events-none absolute left-3.5 font-mono text-sm transition-colors duration-200",
                focused ? "text-brand" : "text-muted-foreground/70",
              )}
            >
              &gt;
            </span>
          ) : (
            <Search
              className="pointer-events-none absolute left-3 size-3.5 text-muted-foreground"
              aria-hidden
            />
          )}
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
              "font-mono",
              isHero
                ? "h-12 border-0 bg-transparent pl-8 text-[15px] shadow-none focus-visible:ring-0"
                : "h-10 pl-8 text-sm",
            )}
          />
        </div>
        <Button
          type="submit"
          disabled={isLoading}
          size={isHero ? "lg" : "default"}
          className={cn("gap-1.5 sm:w-auto", isHero && "h-11 px-4")}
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
          className="mt-2 text-sm text-destructive"
        >
          {error}
        </p>
      ) : null}
    </form>
  );
}
