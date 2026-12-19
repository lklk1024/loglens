# Deploying LogLens to GitHub Pages

LogLens is a static export, so GitHub Pages can host it for free with no cloud subscription.

1. Repository **Settings → Pages → Build and deployment → Source: GitHub Actions**
   (or `gh api -X POST repos/<owner>/<repo>/pages -f build_type=workflow`).
2. Push to `main` (or run the workflow manually). `.github/workflows/github-pages.yml`
   runs the tests, builds with `BASE_PATH=/<repo>` and publishes `out/`.
3. The site is at `https://<owner>.github.io/<repo>/`.

## Differences from Azure Static Web Apps

GitHub Pages cannot send custom response headers. The Content-Security-Policy and
referrer policy are set as `<meta>` tags in `src/app/layout.tsx`, but
`frame-ancestors`, `X-Content-Type-Options` and `Permissions-Policy` only apply on
Azure (via `public/staticwebapp.config.json`).

To build locally for a sub-path: `BASE_PATH=/loglens npm run build`.
