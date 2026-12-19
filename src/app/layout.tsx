import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "LogLens — access & WAF log analyzer",
  description: "Analyze web access logs and Azure WAF logs in your browser. Nothing is uploaded.",
  referrer: "no-referrer",
};

// GitHub Pages cannot send custom HTTP headers, so the CSP is also set as a
// <meta> tag. (frame-ancestors only works as a header; Azure SWA sends it via
// public/staticwebapp.config.json.)
const CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data: blob:; connect-src 'self'; base-uri 'self'; form-action 'self'";

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <head>
        <meta httpEquiv="Content-Security-Policy" content={CSP} />
      </head>
      <body>{children}</body>
    </html>
  );
}
