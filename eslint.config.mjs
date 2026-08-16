import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
    // backend/ is a separate Python project with its own venv — never
    // frontend lint scope. This wasn't previously reachable in practice
    // (nothing under backend/.venv shipped a .js/.mjs file), but the
    // ml/graphsage milestone's torch dependency does (a bundled debug
    // viewer under torch/utils/model_dump), so this is now load-bearing
    // rather than defensive.
    "backend/**",
  ]),
]);

export default eslintConfig;
