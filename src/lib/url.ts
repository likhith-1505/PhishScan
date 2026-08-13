/**
 * Best-effort hostname extraction for presentation purposes (e.g. showing
 * "example.com" while an investigation is still in flight, before the
 * backend has returned a canonical `domain` field). Never throws — falls
 * back to a naive string trim on malformed input.
 */
export function extractHostnameGuess(rawUrl: string): string {
  try {
    const withScheme = /^[a-zA-Z]+:\/\//.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return rawUrl.toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
  }
}
