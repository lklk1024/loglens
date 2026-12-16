import { describe, expect, it } from "vitest";
import { parseLog } from "@/lib/parser";
import { SAMPLE_LOG } from "@/lib/sample";
import { analyze, summarize } from "@/lib/summary";

describe("sample log", () => {
  const { entries, skipped } = parseLog(SAMPLE_LOG);
  const s = summarize(analyze(entries));

  it("parses every line", () => {
    expect(skipped).toEqual([]);
    expect(entries.length).toBeGreaterThan(30);
  });

  it("only uses documentation IP ranges", () => {
    for (const e of entries) expect(e.ip).toMatch(/^(192\.0\.2|198\.51\.100|203\.0\.113)\./);
  });

  it("shows off every detection rule and a 4xx burst", () => {
    expect(s.byRule.map((r) => r.ruleId).sort()).toEqual(
      ["sensitive-file", "scanner-ua", "sqli", "traversal", "waf-blocked", "xss"].sort(),
    );
    expect(s.burstIps.map((b) => b.ip)).toEqual(["203.0.113.66"]);
  });
});
