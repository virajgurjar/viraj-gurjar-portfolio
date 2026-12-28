# Portfolio Backend (`Cloudflare Workers + D1 + R2`)

Zero-dependency Cloudflare Worker backend replacing Supabase while preserving:
- All `projects` fields, UUIDs, publish flags, categories, and sort order
- `portfolio_settings` (`id = 'main'`) JSON structure
- Owner-only CMS auth (email + password, PBKDF2-SHA256, rate limiting, D1-backed SHA-256 session tokens, no public signup)
- Image/video uploads up to 100 MB (JPEG, PNG, WebP, AVIF, MP4, WebM) with **server-side magic-byte validation**
- Public read-only access for published projects only (drafts never exposed)

> [!IMPORTANT]
> **Production safety:** Do **not** merge branch `feat/backend-migration` into `main` or deploy production until staging is populated, tested, and explicitly approved.

## 1. Run Automated Tests Locally (No Cloudflare Account Needed)

```bash
cd backend
npm test
```

## 2. Export Live Supabase Data (Read-Only, Local Only)

Never commit exported data or keys. `backend/exports/` is gitignored.

```powershell
cd backend
$env:SUPABASE_URL = "https://gbzzfwstixweuxhrcsvo.supabase.co"
# Use a service-role key locally ONLY if you have draft projects or need bucket listing;
# this script performs zero writes or deletes.
$env:SUPABASE_KEY = "<YOUR_KEY>"
node scripts/export-supabase.mjs
```

## 3. Provision Staging Resources (Cloudflare Dashboard / Wrangler)

```bash
cd backend
npx wrangler login
npx wrangler d1 create portfolio-db-staging
npx wrangler r2 bucket create viraj-portfolio-media-staging
```

Update the staging `database_id` and `PUBLIC_MEDIA_BASE_URL` in `wrangler.toml`, then apply the schema:

```bash
npm run db:migrate:staging
```

Generate a password hash and set staging secrets:

```bash
npm run hash-password
npx wrangler secret put OWNER_PASSWORD_HASH --env staging
npx wrangler secret put SESSION_SIGNING_SECRET --env staging
```

*(Recommended for 100 MB direct browser-to-R2 video uploads)* Add R2 S3 API token secrets and set `R2_ACCOUNT_ID` in `wrangler.toml`:

```bash
npx wrangler secret put R2_ACCESS_KEY_ID --env staging
npx wrangler secret put R2_SECRET_ACCESS_KEY --env staging
```

Configure CORS on the R2 bucket so browsers on your frontend origin can send signed `PUT` requests with `Content-Type`.

## 4. Prepare & Import Snapshot into Staging

```bash
node scripts/prepare-import.mjs \
  --export ./exports/<timestamp> \
  --media-base https://<STAGING_MEDIA_DOMAIN_OR_WORKER_MEDIA_URL> \
  --bucket viraj-portfolio-media-staging
```

Then run the generated upload script and apply `import.sql`:

```powershell
./exports/<timestamp>/upload-media-r2.ps1
npx wrangler d1 execute portfolio-db-staging --remote --env staging --file ./exports/<timestamp>/import.sql
```

## 5. Deploy Staging & Verify

```bash
npm run deploy:staging
```

Point `assets/config.js` on branch `feat/backend-migration` to the staging Worker URL, preview locally with `python -m http.server 8000`, and verify:
- Public site renders all published projects & settings (drafts hidden)
- Existing `project.html?id=<uuid>` URLs work
- Admin login rejects wrong email/password and rate-limits after 5 failures
- Non-authenticated calls to `/api/admin/*` return `401`
- Uploading valid images/videos works and spoofed/oversized files are rejected server-side
- Deleting a project removes unreferenced owned media while keeping shared media

## 6. Approved Production Cutover & Rollback

1. Freeze CMS edits briefly and run one final delta export from Supabase.
2. Provision production D1 + R2, migrate schema, set secrets, upload media, import `import.sql`.
3. Update `assets/config.js` to the production Worker URL on `feat/backend-migration`.
4. Merge `feat/backend-migration` into `main` only after owner approval.
5. **Rollback:** Keep Supabase untouched for 14–30 days. Reverting the merge commit on `main` instantly restores the live Supabase-backed site.
