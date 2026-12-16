"use client";

import { useMemo, useState } from "react";
import { toCsv } from "@/lib/csv";
import { parseLog } from "@/lib/parser";
import { SAMPLE_LOG } from "@/lib/sample";
import { analyze, summarize, type AnalyzedEntry } from "@/lib/summary";

const MAX_FILE_BYTES = 50 * 1024 * 1024;
const MAX_ROWS_SHOWN = 500;

function fmtTime(iso: string | null): string {
  return iso ? `${iso.replace("T", " ").slice(0, 19)}` : "—";
}

function download(name: string, content: string) {
  const url = URL.createObjectURL(new Blob([content], { type: "text/csv;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export default function LogLensApp() {
  const [text, setText] = useState("");
  const [fileError, setFileError] = useState<string | null>(null);
  const [ruleFilter, setRuleFilter] = useState<string>("");
  const [ipFilter, setIpFilter] = useState<string>("");
  const [onlySuspicious, setOnlySuspicious] = useState(true);
  const [dragging, setDragging] = useState(false);

  const result = useMemo(() => {
    if (!text.trim()) return null;
    const { entries, skipped } = parseLog(text);
    const analyzed = analyze(entries);
    return { analyzed, skipped, summary: summarize(analyzed) };
  }, [text]);

  const rows = useMemo<AnalyzedEntry[]>(() => {
    if (!result) return [];
    const ip = ipFilter.trim();
    return result.analyzed.filter(
      (e) =>
        (!onlySuspicious || e.findings.length > 0) &&
        (!ruleFilter || e.findings.some((f) => f.ruleId === ruleFilter)) &&
        (!ip || e.ip.includes(ip)),
    );
  }, [result, ruleFilter, ipFilter, onlySuspicious]);

  async function loadFile(file: File | undefined) {
    if (!file) return;
    setFileError(null);
    if (file.size > MAX_FILE_BYTES) {
      setFileError(`File is larger than ${MAX_FILE_BYTES / 1024 / 1024} MB.`);
      return;
    }
    setText(await file.text());
  }

  function reset() {
    setText("");
    setRuleFilter("");
    setIpFilter("");
    setFileError(null);
  }

  const s = result?.summary;

  return (
    <main>
      <header className="top">
        <h1>LogLens</h1>
        <p className="muted">
          Paste or drop a web access log (nginx / Apache combined format) or Azure WAF log (JSON lines).
          Everything runs in your browser — nothing is uploaded.
        </p>
      </header>

      <section
        className={`panel input ${dragging ? "dragging" : ""}`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          void loadFile(e.dataTransfer.files[0]);
        }}
      >
        <textarea
          aria-label="Log text"
          placeholder='203.0.113.7 - - [10/Oct/2026:13:55:36 +0900] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
          value={text}
          onChange={(e) => setText(e.target.value)}
          spellCheck={false}
        />
        <div className="actions">
          <label className="button">
            Open file…
            <input type="file" accept=".log,.txt,.json,.jsonl,text/plain" hidden onChange={(e) => void loadFile(e.target.files?.[0])} />
          </label>
          <button type="button" onClick={() => setText(SAMPLE_LOG)}>
            Load sample
          </button>
          <button type="button" className="ghost" onClick={reset} disabled={!text}>
            Clear
          </button>
          {fileError && <span className="error">{fileError}</span>}
        </div>
      </section>

      {s && result && (
        <>
          <section className="cards">
            <Card label="Requests" value={s.total} />
            <Card label="Suspicious" value={s.suspiciousTotal} tone={s.suspiciousTotal ? "bad" : undefined} />
            <Card label="4xx" value={s.statusClasses["4xx"]} />
            <Card label="5xx" value={s.statusClasses["5xx"]} tone={s.statusClasses["5xx"] ? "warn" : undefined} />
            <Card label="Unparsed lines" value={result.skipped.length} />
            <Card label="Time range (UTC)" value={s.timeRange ? `${fmtTime(s.timeRange.from)} → ${fmtTime(s.timeRange.to).slice(11)}` : "—"} small />
          </section>

          {s.burstIps.length > 0 && (
            <p className="alert">
              4xx burst: {s.burstIps.map((b) => `${b.ip} (${b.count})`).join(", ")} — likely scanning.
            </p>
          )}

          <div className="grid">
            <section className="panel">
              <h2>Findings by rule</h2>
              {s.byRule.length === 0 ? (
                <p className="muted">No suspicious requests found.</p>
              ) : (
                <ul className="chips">
                  {s.byRule.map((r) => (
                    <li key={r.ruleId}>
                      <button
                        type="button"
                        className={ruleFilter === r.ruleId ? "chip active" : "chip"}
                        onClick={() => setRuleFilter(ruleFilter === r.ruleId ? "" : r.ruleId)}
                      >
                        {r.label} <b>{r.count}</b>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="panel">
              <h2>Top IPs</h2>
              <table>
                <thead>
                  <tr><th>IP</th><th>Requests</th><th>Suspicious</th><th>Errors</th></tr>
                </thead>
                <tbody>
                  {s.topIps.map((ip) => (
                    <tr key={ip.ip}>
                      <td>
                        <button type="button" className="link" onClick={() => setIpFilter(ip.ip)}>{ip.ip}</button>
                      </td>
                      <td>{ip.requests}</td>
                      <td className={ip.suspicious ? "bad" : ""}>{ip.suspicious}</td>
                      <td>{ip.errors}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          </div>

          <section className="panel">
            <div className="toolbar">
              <h2>Requests</h2>
              <label>
                <input type="checkbox" checked={onlySuspicious} onChange={(e) => setOnlySuspicious(e.target.checked)} /> Suspicious only
              </label>
              <input aria-label="Filter by IP" placeholder="Filter by IP" value={ipFilter} onChange={(e) => setIpFilter(e.target.value)} />
              {(ruleFilter || ipFilter) && (
                <button type="button" className="ghost" onClick={() => { setRuleFilter(""); setIpFilter(""); }}>
                  Clear filters
                </button>
              )}
              <button type="button" onClick={() => download("loglens-findings.csv", toCsv(rows))} disabled={rows.length === 0}>
                Export CSV ({rows.length})
              </button>
            </div>
            <div className="scroll">
              <table className="requests">
                <thead>
                  <tr><th>#</th><th>Time (UTC)</th><th>IP</th><th>Request</th><th>Status</th><th>Findings</th></tr>
                </thead>
                <tbody>
                  {rows.slice(0, MAX_ROWS_SHOWN).map((e) => (
                    <tr key={e.lineNo}>
                      <td className="muted">{e.lineNo}</td>
                      <td className="nowrap">{fmtTime(e.timestamp)}</td>
                      <td>{e.ip}</td>
                      <td className="path">
                        <span className="method">{e.method || (e.source === "waf" ? "WAF" : "")}</span> {e.path}
                        {e.waf && <div className="muted small">{e.waf.action} · {e.waf.ruleId} {e.waf.message}</div>}
                      </td>
                      <td>{e.status ?? "—"}</td>
                      <td>
                        {e.findings.map((f) => (
                          <span key={f.ruleId} className={`tag ${f.severity}`}>{f.label}</span>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {rows.length > MAX_ROWS_SHOWN && (
                <p className="muted small">Showing first {MAX_ROWS_SHOWN} of {rows.length}. Export CSV for all rows.</p>
              )}
              {rows.length === 0 && <p className="muted">No requests match the filters.</p>}
            </div>
          </section>
        </>
      )}

      <footer className="muted small">LogLens · MIT License · detection rules are heuristics, not a replacement for a WAF.</footer>
    </main>
  );
}

function Card({ label, value, tone, small }: { label: string; value: number | string; tone?: "bad" | "warn"; small?: boolean }) {
  return (
    <div className={`card ${tone ?? ""}`}>
      <div className="muted small">{label}</div>
      <div className={small ? "value small-value" : "value"}>{value}</div>
    </div>
  );
}
