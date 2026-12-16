import type { LogEntry } from "./parser";

export type Severity = "high" | "medium" | "low";

export interface Finding {
  ruleId: string;
  label: string;
  severity: Severity;
}

export interface Rule {
  id: string;
  label: string;
  severity: Severity;
  /** Gets the entry and the decoded, lowercased request target */
  test: (entry: LogEntry, target: string) => boolean;
}

/** URL-decode up to twice (double encoding), lowercase, "+" → space. Never throws. */
export function decodeTarget(path: string): string {
  let out = path.replace(/\+/g, " ");
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(out);
      if (next === out) break;
      out = next;
    } catch {
      break;
    }
  }
  return out.toLowerCase();
}

const SQLI =
  /(\bunion\b[\s\S]*\bselect\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+|\bor\s+1\s*=\s*1\b|\bsleep\s*\(|\bbenchmark\s*\(|\binformation_schema\b|;\s*drop\s+table\b)/;
const XSS = /(<\s*script|javascript:|\bon(error|load|mouseover)\s*=|<\s*svg[^>]*\bon\w+\s*=|\balert\s*\()/;
const TRAVERSAL = /(\.\.\/|\.\.\\|\/etc\/passwd|\bwin\.ini\b)/;
const SENSITIVE = /(\/\.env(\b|$)|\/\.git\/|\/wp-login\.php|\/phpmyadmin\b|\/\.aws\/|\/server-status\b)/;
const SCANNER = /(sqlmap|nikto|nuclei|masscan|zgrab|wpscan|dirbuster|gobuster)/i;

export const RULES: Rule[] = [
  { id: "sqli", label: "SQL injection", severity: "high", test: (_e, t) => SQLI.test(t) },
  { id: "xss", label: "Cross-site scripting (XSS)", severity: "high", test: (_e, t) => XSS.test(t) },
  { id: "traversal", label: "Path traversal", severity: "high", test: (_e, t) => TRAVERSAL.test(t) },
  { id: "sensitive-file", label: "Sensitive file probe", severity: "medium", test: (_e, t) => SENSITIVE.test(t) },
  { id: "scanner-ua", label: "Scanner user agent", severity: "medium", test: (e) => SCANNER.test(e.userAgent) },
  {
    id: "waf-blocked",
    label: "Blocked by WAF",
    severity: "medium",
    test: (e) => !!e.waf && /block|deny/i.test(e.waf.action),
  },
];

export function detect(entry: LogEntry): Finding[] {
  const target = decodeTarget(entry.path);
  return RULES.filter((r) => r.test(entry, target)).map(({ id, label, severity }) => ({
    ruleId: id,
    label,
    severity,
  }));
}
