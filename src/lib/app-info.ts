import packageJson from "../../package.json";

/**
 * Static product-identity constants for Settings → About. Reuses the exact
 * copy already established in `components/layout/footer.tsx` — About is a
 * distinct, technical product-info panel (not a duplicate of the
 * marketing `/about` page), but the brand facts it states should never
 * drift from what the rest of the app already says.
 */
export const APP_NAME = "PhishScan";
export const APP_ORG = "Lukstack";
export const APP_TAGLINE = "Infrastructure intelligence for suspicious URLs.";
export const APP_CREATOR = "Likhith Kumar B";

/**
 * `package.json`'s own version — `resolveJsonModule` is already on in
 * `tsconfig.json`, so this is a direct, real import rather than a
 * hand-maintained constant that could drift from the actual package
 * version.
 */
export const APP_VERSION: string = packageJson.version;
