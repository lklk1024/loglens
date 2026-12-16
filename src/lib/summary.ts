import { detect, type Finding } from "./detect";
import type { LogEntry } from "./parser";

export interface AnalyzedEntry extends LogEntry {
  findings: Finding[];
}

export type StatusClass = "2xx" | "3xx" | "4xx" | "5xx" | "other";

export interface IpStat {
  ip: string;
  requests: number;
  suspicious: number;
  /** 4xx + 5xx responses */
  errors: number;
}

export interface Summary {
  total: number;
  suspiciousTotal: number;
  statusClasses: Record<StatusClass, number>;
  byRule: { ruleId: string; label: string; count: number }[];
  topIps: IpStat[];
  burstIps: { ip: string; count: number }[];
  timeRange: { from: string; to: string } | null;
}

export interface SummaryOptions {
  topN?: number;
  /** An IP with at least this many 4xx responses is reported as a burst */
  burstThreshold?: number;
}

export function analyze(entries: LogEntry[]): AnalyzedEntry[] {
  return entries.map((e) => ({ ...e, findings: detect(e) }));
}

function statusClass(status: number | null): StatusClass {
  if (status === null) return "other";
  if (status >= 200 && status < 300) return "2xx";
  if (status >= 300 && status < 400) return "3xx";
  if (status >= 400 && status < 500) return "4xx";
  if (status >= 500 && status < 600) return "5xx";
  return "other";
}

export function summarize(entries: AnalyzedEntry[], opts: SummaryOptions = {}): Summary {
  const topN = opts.topN ?? 10;
  const burstThreshold = opts.burstThreshold ?? 20;

  const statusClasses: Record<StatusClass, number> = { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, other: 0 };
  const rules = new Map<string, { ruleId: string; label: string; count: number }>();
  const ips = new Map<string, IpStat & { client4xx: number }>();
  let suspiciousTotal = 0;
  let from: string | null = null;
  let to: string | null = null;

  for (const e of entries) {
    const cls = statusClass(e.status);
    statusClasses[cls] += 1;
    if (e.findings.length > 0) suspiciousTotal += 1;
    for (const f of e.findings) {
      const r = rules.get(f.ruleId) ?? { ruleId: f.ruleId, label: f.label, count: 0 };
      r.count += 1;
      rules.set(f.ruleId, r);
    }
    const s = ips.get(e.ip) ?? { ip: e.ip, requests: 0, suspicious: 0, errors: 0, client4xx: 0 };
    s.requests += 1;
    if (e.findings.length > 0) s.suspicious += 1;
    if (cls === "4xx" || cls === "5xx") s.errors += 1;
    if (cls === "4xx") s.client4xx += 1;
    ips.set(e.ip, s);
    if (e.timestamp) {
      if (from === null || e.timestamp < from) from = e.timestamp;
      if (to === null || e.timestamp > to) to = e.timestamp;
    }
  }

  const all = [...ips.values()];
  return {
    total: entries.length,
    suspiciousTotal,
    statusClasses,
    byRule: [...rules.values()].sort((a, b) => b.count - a.count || a.ruleId.localeCompare(b.ruleId)),
    topIps: all
      .slice()
      .sort((a, b) => b.requests - a.requests || b.suspicious - a.suspicious || a.ip.localeCompare(b.ip))
      .slice(0, topN)
      .map(({ ip, requests, suspicious, errors }) => ({ ip, requests, suspicious, errors })),
    burstIps: all
      .filter((s) => s.client4xx >= burstThreshold)
      .sort((a, b) => b.client4xx - a.client4xx)
      .map((s) => ({ ip: s.ip, count: s.client4xx })),
    timeRange: from && to ? { from, to } : null,
  };
}
