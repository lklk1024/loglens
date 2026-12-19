import type { NextConfig } from "next";

// Static export: the whole app is HTML/JS/CSS in `out/`, served as-is by
// Azure Static Web Apps or GitHub Pages. No server needed.
// BASE_PATH is set when the site lives under a sub-path, e.g. "/loglens"
// on GitHub Pages (https://<user>.github.io/loglens/). Empty by default.
const basePath = process.env.BASE_PATH ?? "";

const nextConfig: NextConfig = {
  output: "export",
  reactStrictMode: true,
  basePath,
  trailingSlash: true,
};

export default nextConfig;
