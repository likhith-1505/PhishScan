import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Produces a minimal .next/standalone server with only the traced
  // runtime files, so the production container doesn't need node_modules.
  output: "standalone",
};

export default nextConfig;
