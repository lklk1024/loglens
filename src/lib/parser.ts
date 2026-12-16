export type LogSource = "access" | "waf";

export interface WafInfo {
  action: string;
  ruleId: string;
  message: string;
}

export interface LogEntry {
  /** 1-based line number in the original input */
  lineNo: number;
  raw: string;
  source: LogSource;
  /** ISO 8601 (UTC) or null when the line has no usable time */
  timestamp: string | null;
  ip: string;
  method: string;
  /** Path + query string, still URL-encoded as logged */
  path: string;
  status: number | null;
  bytes: number | null;
  userAgent: string;
  waf?: WafInfo;
}

const MONTHS: Record<string, string> = {
  Jan: "01", Feb: "02", Mar: "03", Apr: "04", May: "05", Jun: "06",
  Jul: "07", Aug: "08", Sep: "09", Oct: "10", Nov: "11", Dec: "12",
};

// ip ident user [time] "request" status bytes ["referer" "user-agent"]
const ACCESS_RE =
  /^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?/;

// 10/Oct/2026:13:55:36 +0900
const CLF_TIME_RE = /^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/;

function clfTimeToIso(value: string): string | null {
  const m = CLF_TIME_RE.exec(value);
  if (!m) return null;
  const [, dd, mon, yyyy, hh, mi, ss, sign, oh, om] = m;
  const mm = MONTHS[mon];
  if (!mm) return null;
  const d = new Date(`${yyyy}-${mm}-${dd}T${hh}:${mi}:${ss}${sign}${oh}:${om}`);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function toIso(value: unknown): string | null {
  if (typeof value !== "string" || value === "") return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export function parseAccessLine(line: string, lineNo: number): LogEntry | null {
  const m = ACCESS_RE.exec(line);
  if (!m) return null;
  const [, ip, time, request, status, bytes, , userAgent] = m;
  const [method = "", path = ""] = request.split(" ");
  return {
    lineNo,
    raw: line,
    source: "access",
    timestamp: clfTimeToIso(time),
    ip,
    method,
    path,
    status: Number(status),
    bytes: bytes === "-" ? null : Number(bytes),
    userAgent: userAgent ?? "",
  };
}

function str(v: unknown): string {
  return typeof v === "string" ? v : typeof v === "number" ? String(v) : "";
}

/** Strip scheme, host and port from a full URL; keep path + query. */
function pathOnly(uri: string): string {
  const m = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*(.*)$/i.exec(uri);
  if (!m) return uri;
  return m[1] === "" ? "/" : m[1];
}

/**
 * Azure WAF diagnostic log record (one JSON object per line).
 * Supports Application Gateway (clientIp, ruleId, message) and
 * Front Door (clientIP, ruleName, full requestUri) field names.
 */
export function parseWafJsonLine(line: string, lineNo: number): LogEntry | null {
  let obj: unknown;
  try {
    obj = JSON.parse(line);
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  const rec = obj as Record<string, unknown>;
  const p = (rec.properties && typeof rec.properties === "object" ? rec.properties : rec) as Record<string, unknown>;
  const ip = str(p.clientIp ?? p.clientIP ?? p.clientIp_s);
  if (!ip) return null;
  const details = (p.details && typeof p.details === "object" ? p.details : {}) as Record<string, unknown>;
  return {
    lineNo,
    raw: line,
    source: "waf",
    timestamp: toIso(rec.timeStamp ?? rec.time ?? rec.TimeGenerated),
    ip,
    method: str(p.httpMethod),
    path: pathOnly(str(p.requestUri)),
    status: null,
    bytes: null,
    userAgent: str(p.userAgent),
    waf: {
      action: str(p.action),
      ruleId: str(p.ruleId ?? p.ruleName),
      message: str(p.message ?? details.msg),
    },
  };
}

export interface ParseResult {
  entries: LogEntry[];
  /** Line numbers that were not blank but could not be parsed */
  skipped: number[];
}

export function parseLog(text: string): ParseResult {
  const entries: LogEntry[] = [];
  const skipped: number[] = [];
  const lines = text.split("\n");
  lines.forEach((rawLine, i) => {
    const line = rawLine.replace(/\r$/, "");
    if (line.trim() === "") return;
    const lineNo = i + 1;
    const entry = line.trimStart().startsWith("{")
      ? parseWafJsonLine(line, lineNo)
      : parseAccessLine(line, lineNo);
    if (entry) entries.push(entry);
    else skipped.push(lineNo);
  });
  return { entries, skipped };
}
