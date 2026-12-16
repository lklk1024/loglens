import type { AnalyzedEntry } from "./summary";

/**
 * Escape one CSV cell. Log data is attacker-controlled, so cells that a
 * spreadsheet would treat as a formula (= + - @ tab CR) get a leading "'".
 */
export function csvCell(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return "";
  let s = String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

const HEADER = ["line", "timestamp", "ip", "method", "path", "status", "rules", "user_agent"];

export function toCsv(rows: AnalyzedEntry[]): string {
  const lines = [HEADER.join(",")];
  for (const r of rows) {
    lines.push(
      [r.lineNo, r.timestamp, r.ip, r.method, r.path, r.status, r.findings.map((f) => f.ruleId).join(";"), r.userAgent]
        .map(csvCell)
        .join(","),
    );
  }
  return lines.join("\r\n");
}
