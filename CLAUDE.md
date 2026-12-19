# CLAUDE.md — project context for Claude Code

This file is read by Claude Code at the start of every session. It is the
"harness" for this repo: what the project is, how to work in it, and what
"done" means. Keep it short and keep it true.

## What this project is

LogLens is a small Next.js (App Router, TypeScript) app that analyzes web
access logs and Azure WAF logs **entirely in the browser**. Users paste or
drop a log file; LogLens parses it, flags suspicious requests (SQLi, XSS,
path traversal, sensitive-file probes, scanner user agents, 4xx bursts) and
shows a summary they can filter and export as CSV.

Log data never leaves the browser. There is no API route and no backend.
Do not add one without asking.

## Layout

- `src/lib/` — pure, framework-free logic. Every function here has tests.
  - `parser.ts`  — line parsers (combined access log, Azure WAF JSON) + `parseLog`
  - `detect.ts`  — detection rules, `detect(entry)` → findings
  - `summary.ts` — aggregates for the dashboard
  - `csv.ts`     — CSV export (with formula-injection guard)
  - `sample.ts`  — sample log used by the "Load sample" button
- `src/app/` — UI only (`LogLensApp.tsx`). Components call `src/lib`; no parsing logic in components.
- `public/staticwebapp.config.json` — Azure Static Web Apps config (security headers).
- `.github/workflows/` — CI (typecheck/test/build), GitHub Pages deploy (live) and Azure deploy.
- `tests/` — Vitest unit tests, one file per module in `src/lib`, plus
  `app.test.tsx` (UI smoke test in jsdom: load sample, filter, XSS-safe rendering).

## Commands

- `npm run dev`        — local dev server (http://localhost:3000)
- `npm test`           — Vitest, run once
- `npm run typecheck`  — `tsc --noEmit`
- `npm run build`      — static export to `out/` (used by Azure Static Web Apps)

Run `npm run typecheck && npm test && npm run build` before saying a change is done.

## How to work here

1. **Tests first.** For any change in `src/lib`, write or update the test in
   `tests/` first, run it, and see it fail for the right reason. Then implement.
2. **Small steps.** One behavior per change. Commit messages use
   `test:`, `feat:`, `fix:`, `docs:`, `chore:` prefixes.
3. **Review before done.** After implementing, re-read the diff and check:
   - Does every new branch have a test?
   - Any untrusted input rendered or exported without escaping? (React escapes
     text; never use `dangerouslySetInnerHTML`. CSV cells must go through `csvCell`.)
   - Any input that can throw (bad JSON, bad URI encoding) handled without crashing?
4. **Don't guess formats.** If a log format detail is unclear, add a fixture
   line to the test and make the parser tolerant, rather than assuming.

## Conventions

- TypeScript `strict`. No `any` in `src/lib`.
- Parsers return `null` for lines they don't understand; they never throw.
- Detection rules are data (`RULES` array) so adding a rule = one object + one test.
- Sample data uses documentation IP ranges only (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24). Never commit real logs, real IPs, or customer data.
- UI text is English; keep it plain.

## Out of scope (ask first)

- Server-side upload, storage, or any network call with log data
- New runtime dependencies (the app currently depends only on next/react)
- Changing the deploy targets (GitHub Pages is live; Azure Static Web Apps is supported)
