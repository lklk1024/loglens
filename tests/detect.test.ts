import { describe, expect, it } from "vitest";
import { decodeTarget, detect, RULES } from "@/lib/detect";
import type { LogEntry } from "@/lib/parser";

function entry(path: string, extra: Partial<LogEntry> = {}): LogEntry {
  return {
    lineNo: 1, raw: "", source: "access", timestamp: null, ip: "203.0.113.1",
    method: "GET", path, status: 200, bytes: 0, userAgent: "Mozilla/5.0", ...extra,
  };
}
const ids = (e: LogEntry) => detect(e).map((f) => f.ruleId);

describe("decodeTarget", () => {
  it("URL-decodes (twice, for double encoding), lowercases and turns + into spaces", () => {
    expect(decodeTarget("/A?q=%2527UNION+SELECT")).toBe("/a?q='union select");
  });
  it("does not throw on malformed percent-encoding", () => {
    expect(() => decodeTarget("/x?q=%E0%A4%A")).not.toThrow();
    expect(decodeTarget("/x?q=%E0%A4%A")).toBe("/x?q=%e0%a4%a");
  });
});

describe("detect", () => {
  it("returns no findings for a normal request", () => {
    expect(detect(entry("/products/42?color=blue"))).toEqual([]);
  });

  it.each([
    "/item?id=1%27%20OR%201%3D1",
    "/item?id=1 UNION SELECT username,password FROM users",
    "/item?id=1;sleep(5)",
    "/q?x=information_schema.tables",
  ])("flags SQL injection: %s", (p) => {
    expect(ids(entry(p))).toContain("sqli");
  });

  it.each([
    "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
    "/p?u=javascript:alert(document.cookie)",
    '/p?x=<img src=x onerror=alert(1)>',
  ])("flags XSS: %s", (p) => {
    expect(ids(entry(p))).toContain("xss");
  });

  it.each(["/download?file=../../../../etc/passwd", "/a/%2e%2e%2f%2e%2e%2fwin.ini"])(
    "flags path traversal: %s",
    (p) => expect(ids(entry(p))).toContain("traversal"),
  );

  it.each(["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/index.php"])(
    "flags sensitive file probes: %s",
    (p) => expect(ids(entry(p))).toContain("sensitive-file"),
  );

  it("does not flag look-alike normal paths", () => {
    expect(ids(entry("/environment/settings"))).toEqual([]);
    expect(ids(entry("/blog/selecting-a-union-rep"))).toEqual([]);
  });

  it("flags known scanner user agents", () => {
    expect(ids(entry("/", { userAgent: "sqlmap/1.8#stable (https://sqlmap.org)" }))).toContain("scanner-ua");
    expect(ids(entry("/", { userAgent: "Mozilla/5.00 (Nikto/2.5.0)" }))).toContain("scanner-ua");
  });

  it("flags requests the WAF blocked", () => {
    const e = entry("/", { source: "waf", status: null, waf: { action: "Blocked", ruleId: "942100", message: "" } });
    expect(ids(e)).toContain("waf-blocked");
    const matched = entry("/", { source: "waf", status: null, waf: { action: "Matched", ruleId: "1", message: "" } });
    expect(ids(matched)).not.toContain("waf-blocked");
  });

  it("returns each rule at most once per entry", () => {
    const found = ids(entry("/x?a=' or 1=1&b=union select 1"));
    expect(found.filter((r) => r === "sqli")).toHaveLength(1);
  });

  it("every rule has an id, label and severity", () => {
    for (const r of RULES) {
      expect(r.id).toMatch(/^[a-z-]+$/);
      expect(r.label.length).toBeGreaterThan(0);
      expect(["high", "medium", "low"]).toContain(r.severity);
    }
  });
});
