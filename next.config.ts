import type { NextConfig } from "next";

// Static export: the whole app is HTML/JS/CSS in `out/`,
// which Azure Static Web Apps serves directly. No server needed.
// BASE_PATH is only needed if the site is ever hosted under a sub-path
// (e.g. "/loglens"). Empty by default.
const basePath = process.env.BASE_PATH ?? "";

const nextConfig: NextConfig = {
  output: "export",
  reactStrictMode: true,
  basePath,
  trailingSlash: true,
};

export default nextConfig;
