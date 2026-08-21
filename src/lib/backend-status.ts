/**
 * Settings → About's "Backend" status check — the one place in the app
 * that calls the backend's own `/health` endpoint (see
 * `backend/src/api/routes/health.py`) purely to report Operational /
 * Unavailable, never automatically, only on an explicit "Check again"
 * click (see `about-section.tsx`).
 *
 * `/health` responds with exactly `{ status, environment, version }` —
 * confirmed the only safe, already-public source of version/environment
 * information this build has. It does not expose per-provider enrichment
 * availability, so this deliberately does not claim an "Enrichment
 * Available/Degraded/Unavailable" status that the backend can't actually
 * back up; adding that would mean changing the wire contract for a
 * cosmetic Settings feature, which is explicitly out of scope for this
 * milestone.
 */
export type BackendHealthResult =
  | { kind: "not-configured" }
  | { kind: "operational"; environment: string; version: string }
  | { kind: "unavailable" }
  | { kind: "malformed" };

/** Mirrors `investigation-service.instance.ts`'s own resolution of the configured backend base URL. */
export function getConfiguredApiBaseUrl(): string | null {
  const raw = process.env.NEXT_PUBLIC_API_BASE_URL?.trim();
  return raw ? raw.replace(/\/+$/, "") : null;
}

function isHealthShape(value: unknown): value is { status: string; environment: string; version: string } {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.status === "string" && typeof v.environment === "string" && typeof v.version === "string";
}

export async function checkBackendHealth(timeoutMs = 5000): Promise<BackendHealthResult> {
  const baseUrl = getConfiguredApiBaseUrl();
  if (!baseUrl) {
    // No backend is configured at all — this build is running the fully
    // client-side mock service (see investigation-service.instance.ts).
    // There is nothing to check, so this is honestly reported as "not
    // applicable", never as "Unavailable" (which would wrongly imply a
    // real backend that failed to respond).
    return { kind: "not-configured" };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`${baseUrl}/api/v1/health`, { signal: controller.signal, cache: "no-store" });
    if (!response.ok) return { kind: "unavailable" };
    const body: unknown = await response.json().catch(() => null);
    if (!isHealthShape(body)) return { kind: "malformed" };
    if (body.status !== "ok") return { kind: "unavailable" };
    return { kind: "operational", environment: body.environment, version: body.version };
  } catch {
    // Network failure, timeout (via the abort above), or an unparseable
    // response — all indistinguishable from "the backend isn't reachable"
    // from here, and none of them should ever throw out to the caller.
    return { kind: "unavailable" };
  } finally {
    clearTimeout(timeout);
  }
}
