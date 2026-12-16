import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "LogLens — access & WAF log analyzer",
  description: "Analyze web access logs and Azure WAF logs in your browser. Nothing is uploaded.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
