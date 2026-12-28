// Migration branch config (feat/backend-migration).
// Public API base URL only — never put passwords, secrets, or R2 keys here.
// Set this to your local Wrangler URL (http://127.0.0.1:8787) or deployed staging Worker URL.
// Production stays on Supabase on `main` until migration is verified and approved.
const API_BASE_URL = 'https://REPLACE_WITH_STAGING_WORKER_URL';

window.API_CONFIG = { baseUrl: API_BASE_URL };
