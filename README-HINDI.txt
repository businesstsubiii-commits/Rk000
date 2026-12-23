R K SUPERMART - CLOUDFLARE PAGES + D1

Project files:
- public/index.html : complete existing website frontend
- public/_worker.js : Pages Advanced Mode API + admin login + D1 backend
- wrangler.toml : Pages project configuration

IMPORTANT: Cloudflare Pages Functions are not supported by dashboard Direct Upload. Use Git integration (GitHub) or Wrangler CLI to deploy this project.

DASHBOARD SETUP:
1. Upload this project to a GitHub repository, preserving the folder structure.
2. Cloudflare Dashboard > Workers & Pages > Create application > Pages > Connect to Git.
3. Select the repository. Build command: leave blank. Build output directory: public.
4. Deploy. The Pages project should receive a *.pages.dev URL.
5. Open Pages project > Settings > Bindings > Add > D1 database. Variable name: DB. Select your D1 database. Save and redeploy.
6. Pages project > Settings > Variables and Secrets > add Secret named SESSION_SECRET. Use a long random value (at least 32 characters). Save and redeploy.
7. Open https://YOUR-PROJECT.pages.dev/setup-owner and create the first owner username/password. Use a unique password of at least 12 characters.
8. Open https://YOUR-PROJECT.pages.dev and sign in through Admin.

D1 schema is created automatically when the Pages Function first runs.

DATA WARNING:
This version uses Cloudflare D1 only. It does not automatically import old Supabase data. Export/backup old Supabase data before switching if you still need it.

SECURITY:
Do not put SESSION_SECRET or admin passwords in GitHub or in public files. Add SESSION_SECRET through Cloudflare Pages Secrets.
