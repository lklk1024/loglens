import { describe, expect, it } from "vitest";
import { parseAccessLine, parseLog, parseWafJsonLine } from "@/lib/parser";

const ACCESS =
  '203.0.113.7 - - [10/Oct/2026:13:55:36 +0900] "GET /search?q=shoes HTTP/1.1" 200 2326 "https://shop.example.com/" "Mozilla/5.0 (Windows NT 10.0)"';

describe("parseAccessLine (combined / common log format)", () => {
  it("parses a combined log line", () => {
    const e = parseAccessLine(ACCESS, 1);
    expect(e).not.toBeNull();
    expect(e).toMatchObject({
      lineNo: 1,
      source: "access",
      ip: "203.0.113.7",
      method: "GET",
      path: "/search?q=shoes",
      status: 200,
      bytes: 2326,
      userAgent: "Mozilla/5.0 (Windows NT 10.0)",
    });
  });

  it("converts the timestamp (with offset) to ISO UTC", () => {
    expect(parseAccessLine(ACCESS, 1)?.timestamp).toBe("2026-10-10T04:55:36.000Z");
  });

  it("accepts common log format without referer / user agent", () => {
    const e = parseAccessLine('192.0.2.1 - - [01/Dec/2026:00:00:00 +0000] "POST /login HTTP/1.1" 401 -', 3);
    expect(e).toMatchObject({ ip: "192.0.2.1", method: "POST", status: 401, bytes: null, userAgent: "" });
  });

  it("returns null for lines it does not understand", () => {
    expect(parseAccessLine("hello world", 1)).toBeNull();
    expect(parseAccessLine("", 1)).toBeNull();
  });
});

describe("parseWafJsonLine (Azure WAF diagnostic logs)", () => {
  it("parses an Application Gateway firewall log record", () => {
    const line = JSON.stringify({
      timeStamp: "2026-12-01T03:04:05Z",
      category: "ApplicationGatewayFirewallLog",
      properties: {
        clientIp: "198.51.100.23",
        requestUri: "/products?id=1%27%20OR%201%3D1",
        ruleId: "942100",
        message: "SQL Injection Attack Detected via libinjection",
        action: "Blocked",
        hostname: "shop.example.com",
      },
    });
    expect(parseWafJsonLine(line, 5)).toMatchObject({
      lineNo: 5,
      source: "waf",
      ip: "198.51.100.23",
      path: "/products?id=1%27%20OR%201%3D1",
      timestamp: "2026-12-01T03:04:05.000Z",
      status: null,
      waf: { action: "Blocked", ruleId: "942100", message: "SQL Injection Attack Detected via libinjection" },
    });
  });

  it("parses a Front Door WAF record (clientIP, full URL, ruleName)", () => {
    const line = JSON.stringify({
      time: "2026-12-01T05:00:00Z",
      category: "FrontDoorWebApplicationFirewallLog",
      properties: {
        clientIP: "203.0.113.50",
        requestUri: "https://shop.example.com:443/.env",
        ruleName: "Microsoft_DefaultRuleSet-2.1-LFI-930130",
        action: "Block",
      },
    });
    expect(parseWafJsonLine(line, 1)).toMatchObject({
      ip: "203.0.113.50",
      path: "/.env",
      waf: { action: "Block", ruleId: "Microsoft_DefaultRuleSet-2.1-LFI-930130" },
    });
  });

  it("returns null for invalid JSON or JSON without a client IP", () => {
    expect(parseWafJsonLine("{not json", 1)).toBeNull();
    expect(parseWafJsonLine('{"properties":{}}', 1)).toBeNull();
    expect(parseWafJsonLine("[1,2,3]", 1)).toBeNull();
  });
});

describe("parseLog", () => {
  it("parses mixed formats, skips blank lines, and reports unparsed line numbers", () => {
    const waf = JSON.stringify({ timeStamp: "2026-12-01T00:00:00Z", properties: { clientIp: "192.0.2.9", requestUri: "/", action: "Matched" } });
    const text = [ACCESS, "", "garbage line", waf, "\r"].join("\n");
    const { entries, skipped } = parseLog(text);
    expect(entries.map((e) => e.source)).toEqual(["access", "waf"]);
    expect(entries.map((e) => e.lineNo)).toEqual([1, 4]);
    expect(skipped).toEqual([3]);
  });

  it("handles CRLF line endings", () => {
    const { entries } = parseLog(`${ACCESS}\r\n${ACCESS}\r\n`);
    expect(entries).toHaveLength(2);
    expect(entries[0].userAgent).toBe("Mozilla/5.0 (Windows NT 10.0)");
  });
});
