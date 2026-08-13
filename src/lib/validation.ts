import { z } from "zod";

/**
 * Validation for investigation input. Kept independent of any specific
 * transport so it can also validate real API payloads once a backend
 * exists.
 */
export const investigationUrlSchema = z
  .string()
  .trim()
  .min(1, "Enter a URL to investigate.")
  .transform((value) => (/^[a-zA-Z]+:\/\//.test(value) ? value : `https://${value}`))
  .pipe(z.string().url("Enter a valid URL, e.g. https://example.com/login."));

export type InvestigationUrlInput = z.infer<typeof investigationUrlSchema>;

export function parseInvestigationUrl(value: string):
  | { success: true; url: string }
  | { success: false; error: string } {
  const result = investigationUrlSchema.safeParse(value);
  if (result.success) {
    return { success: true, url: result.data };
  }
  return { success: false, error: result.error.issues[0]?.message ?? "Enter a valid URL." };
}
