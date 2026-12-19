# LogLens

**Analyze web access logs and Azure WAF logs in your browser.**
Paste or drop a log file and LogLens shows who is hitting your site, which
requests look like attacks, and lets you filter and export them as CSV.
Nothing is uploaded: there is no backend.

**Live demo:** https://icy-beach-0e427a100.6.azurestaticapps.net/ (Azure Static Web Apps) — click "Load sample".

> 日本語 / 中文の説明は下にあります。 · 中文说明见下方。

<!-- Screenshot slot: run `npm run dev`, click "Load sample", save as docs/screenshot.png, then uncomment:
![LogLens screenshot](docs/screenshot.png)
-->

## Features

- **Two log formats, auto-detected per line**
  - nginx / Apache *combined* and *common* access logs
  - Azure WAF diagnostic logs as JSON lines (Application Gateway and Front Door field names)
- **Detection rules** (heuristics, URL-decoded twice to catch double encoding)
  - SQL injection, XSS, path traversal
  - Sensitive file probes (`/.env`, `/.git/`, `wp-login.php`, …)
  - Scanner user agents (sqlmap, Nikto, nuclei, …)
  - Requests the WAF blocked
  - 4xx bursts per IP (typical of directory scanning)
- **Dashboard**: request / suspicious / 4xx / 5xx counts, time range, findings per rule, top IPs
- **Filter** by rule (click a chip), by IP (click an IP), or show all requests
- **CSV export** of the filtered rows, with spreadsheet formula-injection protection
- **Safe by design**: log data stays in the browser, attacker-controlled strings are rendered as text,
  and the deployed site sends a strict Content-Security-Policy

## Tech stack

Next.js 16 (App Router, static export) · React 19 · TypeScript (strict) · Vitest + Testing Library ·
GitHub Actions · Azure Static Web Apps

## Run locally

```bash
npm ci
npm run dev        # http://localhost:3000 → click "Load sample"
npm test           # 48 tests (logic + UI smoke tests)
npm run typecheck
npm run build      # static site in out/
```

Node.js 20 or later.

## Project structure

```
src/lib/        pure logic, fully unit-tested
  parser.ts       access log + Azure WAF JSON parsers
  detect.ts       detection rules (a rule = one object in RULES)
  summary.ts      aggregates for the dashboard
  csv.ts          CSV export with formula-injection guard
  sample.ts       sample log (documentation IP ranges only)
src/app/        UI (LogLensApp.tsx)
tests/          Vitest tests, one per module + UI smoke test
public/staticwebapp.config.json   Azure SWA config (security headers)
.github/workflows/                CI and Azure deploy
CLAUDE.md       project context for Claude Code (see below)
```

## How this was built: an AI-assisted workflow

This project was built with [Claude Code](https://claude.com/claude-code) as a pair programmer.
The point is not "AI wrote it" but that the AI works inside a harness that keeps the output
reviewable and correct. The same workflow is what I use on client projects.

1. **Project context first — [`CLAUDE.md`](CLAUDE.md).**
   Before any code, I write down what the app is, the layout, the commands, the conventions
   ("parsers never throw", "no backend", "documentation IPs only") and the definition of done.
   Claude Code reads it at the start of every session, so every change follows the same rules.
   The file in this repo is the one that was actually used.

2. **Tests first.**
   The tests for the parser, detection rules, summary and CSV export were written and committed
   *before* the implementation (see the commit history: `test:` comes before `feat:`).
   They failed first, then the implementation made them pass.

3. **Review step before "done".**
   Every change runs `typecheck → test → build`, then the diff is reviewed against the checklist in
   `CLAUDE.md`: is every branch tested, is untrusted input escaped (React text, `csvCell`),
   can any input crash the app (bad JSON, bad `%` encoding)?
   Example from the history: the review changed the tie-break for "Top IPs" to
   "more suspicious first", and the test was updated to state that explicitly.

4. **Small, labeled commits.** `chore:` / `test:` / `feat:` / `docs:` so a reviewer can follow
   the reasoning step by step.

5. **CI as the final gate.** GitHub Actions runs the same checks on every push and pull request.

## Deploy to Azure

The app is a static export, so Azure Static Web Apps (Free plan) is enough.
See [`docs/DEPLOY_AZURE.md`](docs/DEPLOY_AZURE.md) for the step-by-step
(Azure CLI + GitHub Actions, or a one-off deploy from your machine).

## Limits

The detection rules are simple pattern heuristics for triage. They will miss some attacks and may flag
some odd-but-harmless URLs. They are not a replacement for a WAF or a SIEM.

## License

MIT

---

## 日本語

**LogLens** は、Web アクセスログと Azure WAF ログをブラウザ上で分析する小さなツールです。
ログを貼り付ける・ドロップするだけで、SQL インジェクション、XSS、パストラバーサル、機密ファイルの探索、
スキャナーの User-Agent、WAF によるブロック、IP ごとの 4xx 多発を検出し、ルール別・IP 別に絞り込んで
CSV で出力できます。ログはブラウザの外に送信されません（バックエンドなし）。

- 技術: Next.js 16 / React 19 / TypeScript / Vitest / GitHub Actions / Azure Static Web Apps
- デモ: https://icy-beach-0e427a100.6.azurestaticapps.net/
- 起動: `npm ci && npm run dev` → 「Load sample」をクリック
- 開発の進め方: `CLAUDE.md`（Claude Code 用のプロジェクト文脈）を最初に書き、テストを先に書いてから実装し、
  型チェック・テスト・ビルドとレビュー観点の確認を通してから完了としています。コミット履歴で順番を確認できます。
- デプロイ手順: `docs/DEPLOY_AZURE.md`

## 中文

**LogLens** 是一个在浏览器里分析 Web 访问日志和 Azure WAF 日志的小工具。
粘贴或拖入日志即可检测 SQL 注入、XSS、路径穿越、敏感文件探测、扫描器 User-Agent、WAF 拦截记录，
以及单个 IP 的 4xx 突增；可按规则或 IP 筛选并导出 CSV。日志不会离开浏览器（没有后端）。

- 技术：Next.js 16 / React 19 / TypeScript / Vitest / GitHub Actions / Azure Static Web Apps
- 在线演示：https://icy-beach-0e427a100.6.azurestaticapps.net/
- 运行：`npm ci && npm run dev`，然后点「Load sample」
- 开发流程：先写 `CLAUDE.md`（给 Claude Code 的项目上下文），先写测试再实现，
  每次改动都跑类型检查、测试、构建并按清单审查后才算完成。提交历史里能看到这个顺序。
- 部署步骤：`docs/DEPLOY_AZURE.md`
