import { describe, expect, it } from "vitest";
import { analyze, summarize } from "@/lib/summary";
import type { LogEntry } from "@/lib/parser";

let n = 0;
function e(ip: string, path: string, status: number | null, timestamp: string | null = null): LogEntry {
  n += 1;
  return { lineNo: n, raw: "", source: "access", timestamp, ip, method: "GET", path, status, bytes: 0, userAgent: "" };
}

describe("analyze + summarize", () => {
  const entries = [
    e("192.0.2.1", "/", 200, "2026-12-01T01:00:00.000Z"),
    e("192.0.2.1", "/about", 301, "2026-12-01T02:00:00.000Z"),
    e("203.0.113.9", "/.env", 404, "2026-12-01T00:30:00.000Z"),
    e("203.0.113.9", "/x?id=1 union select 1", 500),
    e("198.51.100.4", "/", null),
  ];
  const analyzed = analyze(entries);
  const s = summarize(analyzed);

  it("attaches findings to each entry", () => {
    expect(analyzed[2].findings.map((f) => f.ruleId)).toEqual(["sensitive-file"]);
    expect(analyzed[0].findings).toEqual([]);
  });

  it("counts totals and status classes", () => {
    expect(s.total).toBe(5);
    expect(s.suspiciousTotal).toBe(2);
    expect(s.statusClasses).toEqual({ "2xx": 1, "3xx": 1, "4xx": 1, "5xx": 1, other: 1 });
  });

  it("counts findings per rule, most frequent first", () => {
    expect(s.byRule.map((r) => [r.ruleId, r.count])).toEqual([
      ["sqli", 1],
      ["sensitive-file", 1],
    ].sort((a, b) => String(a[0]).localeCompare(String(b[0]))));
  });

  it("lists top IPs by request count with suspicious and error counts", () => {
    expect(s.topIps[0]).toEqual({ ip: "192.0.2.1", requests: 2, suspicious: 0, errors: 0 });
    expect(s.topIps[1]).toEqual({ ip: "203.0.113.9", requests: 2, suspicious: 2, errors: 2 });
    expect(s.topIps).toHaveLength(3);
  });

  it("reports the time range of timestamped entries", () => {
    expect(s.timeRange).toEqual({ from: "2026-12-01T00:30:00.000Z", to: "2026-12-01T02:00:00.000Z" });
    expect(summarize([]).timeRange).toBeNull();
  });

  it("flags IPs with a burst of 4xx responses", () => {
    const many = Array.from({ length: 12 }, (_, i) => e("203.0.113.66", `/p${i}`, 404));
    const sum = summarize(analyze([...entries, ...many]), { burstThreshold: 10 });
    expect(sum.burstIps).toEqual([{ ip: "203.0.113.66", count: 12 }]);
  });

  it("limits topIps to topN", () => {
    expect(summarize(analyzed, { topN: 1 }).topIps).toHaveLength(1);
  });
});
