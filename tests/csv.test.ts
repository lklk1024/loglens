import { describe, expect, it } from "vitest";
import { csvCell, toCsv } from "@/lib/csv";
import { analyze } from "@/lib/summary";

describe("csvCell", () => {
  it("leaves plain values alone", () => {
    expect(csvCell("abc")).toBe("abc");
    expect(csvCell(404)).toBe("404");
    expect(csvCell(null)).toBe("");
  });
  it("quotes values with commas, quotes or newlines", () => {
    expect(csvCell('a,"b"')).toBe('"a,""b"""');
    expect(csvCell("a\nb")).toBe('"a\nb"');
  });
  it("neutralizes spreadsheet formula injection", () => {
    expect(csvCell("=HYPERLINK(\"http://evil\")")).toBe('"\'=HYPERLINK(""http://evil"")"');
    expect(csvCell("+1")).toBe("'+1");
    expect(csvCell("@SUM(A1)")).toBe("'@SUM(A1)");
  });
});

describe("toCsv", () => {
  it("writes a header and one row per entry with rule ids", () => {
    const rows = analyze([
      { lineNo: 7, raw: "", source: "access", timestamp: "2026-12-01T00:00:00.000Z", ip: "203.0.113.9",
        method: "GET", path: "/.env", status: 404, bytes: 0, userAgent: "curl/8.0" },
    ]);
    expect(toCsv(rows).split("\r\n")).toEqual([
      "line,timestamp,ip,method,path,status,rules,user_agent",
      "7,2026-12-01T00:00:00.000Z,203.0.113.9,GET,/.env,404,sensitive-file,curl/8.0",
    ]);
  });
});
