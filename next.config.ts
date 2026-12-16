import type { NextConfig } from "next";

// Static export: the whole app is HTML/JS/CSS in `out/`,
// which Azure Static Web Apps serves directly. No server needed.
const nextConfig: NextConfig = {
  output: "export",
  reactStrictMode: true,
};

export default nextConfig;
