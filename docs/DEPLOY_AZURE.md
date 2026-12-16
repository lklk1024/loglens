# Deploying LogLens to Azure Static Web Apps

LogLens is a static site (`next build` with `output: "export"` writes everything
to `out/`), so the **Free** plan of Azure Static Web Apps is enough. There is no
server, database or API to run.

`public/staticwebapp.config.json` is copied into `out/` and sets security
headers (CSP, `X-Content-Type-Options`, `Referrer-Policy`, `frame-ancestors 'none'`).

## Option A — GitHub Actions (recommended)

1. Create the Static Web App (Azure CLI, or the Portal: *Create a resource → Static Web App → Free, Source: Other*):

   ```bash
   az login
   az group create --name rg-loglens --location eastasia
   az staticwebapp create --name loglens-demo --resource-group rg-loglens \
     --location eastasia --sku Free
   ```

2. Get the deployment token and save it as a repository secret:

   ```bash
   TOKEN=$(az staticwebapp secrets list --name loglens-demo \
     --resource-group rg-loglens --query "properties.apiKey" -o tsv)
   gh secret set AZURE_STATIC_WEB_APPS_API_TOKEN --body "$TOKEN"
   ```

3. Push to `main` (or run the workflow manually). `.github/workflows/azure-static-web-apps.yml`
   runs the tests, builds `out/` and uploads it.

4. Find the URL:

   ```bash
   az staticwebapp show --name loglens-demo --resource-group rg-loglens \
     --query "defaultHostname" -o tsv
   ```

## Option B — deploy once from your machine

```bash
npm ci && npm test && npm run build
npx @azure/static-web-apps-cli deploy ./out --deployment-token "$TOKEN" --env production
```

## Clean up

```bash
az group delete --name rg-loglens
```
