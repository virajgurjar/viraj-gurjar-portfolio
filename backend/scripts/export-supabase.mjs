#!/usr/bin/env node
/**
 * READ-ONLY Supabase export script for local migration prep.
 * Never modifies, updates, or deletes anything in Supabase.
 *
 * Usage (PowerShell):
 *   $env:SUPABASE_URL = "https://gbzzfwstixweuxhrcsvo.supabase.co"
 *   $env:SUPABASE_KEY = "<service_role_key_for_drafts_or_publishable_key>"
 *   node scripts/export-supabase.mjs
 *
 * Note:
 * - Use a read-only/admin key locally when exporting draft projects and listing bucket objects.
 * - Never commit SUPABASE_KEY or the generated backend/exports/ folder to Git.
 */
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const supabaseUrl = String(process.env.SUPABASE_URL || 'https://gbzzfwstixweuxhrcsvo.supabase.co').replace(/\/+$/, '');
const supabaseKey = String(process.env.SUPABASE_KEY || '').trim();
const bucket = String(process.env.SUPABASE_BUCKET || 'portfolio-media').trim();

if (!supabaseKey) {
  console.error('Error: set SUPABASE_KEY in your environment before running this script.');
  console.error('Example (PowerShell): $env:SUPABASE_KEY="<your-key>"; node scripts/export-supabase.mjs');
  process.exit(1);
}

const headers = {
  apikey: supabaseKey,
  Authorization: `Bearer ${supabaseKey}`,
};

async function fetchJson(url, options = {}) {
  const res = await fetch(url, { ...options, headers: { ...headers, ...(options.headers || {}) } });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`HTTP ${res.status} for ${url}: ${body.slice(0, 300)}`);
  }
  return res.json();
}

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function extractBucketObjectPaths(value, prefix, set) {
  if (!value) return;
  if (typeof value === 'string') {
    if (value.startsWith(prefix)) {
      const key = value.slice(prefix.length).split('?')[0].split('#')[0];
      if (key) set.add(decodeURIComponent(key));
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) extractBucketObjectPaths(item, prefix, set);
  } else if (typeof value === 'object') {
    for (const v of Object.values(value)) extractBucketObjectPaths(v, prefix, set);
  }
}

async function listBucketObjects(prefix = '') {
  const items = [];
  let offset = 0;
  const limit = 100;
  while (true) {
    const res = await fetch(`${supabaseUrl}/storage/v1/object/list/${encodeURIComponent(bucket)}`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ prefix, limit, offset, sortBy: { column: 'name', order: 'asc' } }),
    });
    if (!res.ok) {
      throw new Error(`Storage list returned HTTP ${res.status}`);
    }
    const page = await res.json();
    if (!Array.isArray(page) || page.length === 0) break;
    for (const entry of page) {
      const fullPath = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.id === null) {
        const nested = await listBucketObjects(fullPath);
        items.push(...nested);
      } else {
        items.push({ name: fullPath, metadata: entry.metadata || null });
      }
    }
    if (page.length < limit) break;
    offset += limit;
  }
  return items;
}

const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
const outDir = path.resolve(process.env.EXPORT_DIR || path.join(__dirname, '..', 'exports', timestamp));
const mediaDir = path.join(outDir, 'media');
await fs.mkdir(mediaDir, { recursive: true });

console.log(`Exporting READ-ONLY snapshot from ${supabaseUrl}`);
console.log(`Output directory: ${outDir}\n`);

// 1. Export projects (all visible rows allowed by SUPABASE_KEY)
const projects = await fetchJson(`${supabaseUrl}/rest/v1/projects?select=*&order=sort_order.asc,created_at.desc`);
const draftsCount = projects.filter((p) => !p.published).length;
await fs.writeFile(path.join(outDir, 'projects.json'), JSON.stringify(projects, null, 2), 'utf8');
console.log(`- projects.json: ${projects.length} row(s) (${draftsCount} draft(s))`);
if (draftsCount === 0 && supabaseKey.startsWith('sb_publishable_')) {
  console.warn('  Note: publishable key only reads published rows. Re-run with a service-role key locally if you have draft projects.');
}

// 2. Export portfolio_settings
const settingsRows = await fetchJson(`${supabaseUrl}/rest/v1/portfolio_settings?select=*&id=eq.main`);
const settingsRow = Array.isArray(settingsRows) && settingsRows.length > 0 ? settingsRows[0] : null;
await fs.writeFile(path.join(outDir, 'settings.json'), JSON.stringify(settingsRow || { id: 'main', content: {} }, null, 2), 'utf8');
console.log(`- settings.json: ${settingsRow ? 'exported id=main' : 'no row found (empty default written)'}`);

// 3. Collect media object keys from bucket list + referenced URLs
const publicPrefix = `${supabaseUrl}/storage/v1/object/public/${bucket}/`;
const referencedKeys = new Set();
extractBucketObjectPaths(projects, publicPrefix, referencedKeys);
extractBucketObjectPaths(settingsRow?.content || {}, publicPrefix, referencedKeys);

const listedObjects = new Map();
try {
  const entries = await listBucketObjects();
  for (const entry of entries) listedObjects.set(entry.name, entry.metadata);
  console.log(`- storage list: found ${listedObjects.size} object(s) in bucket '${bucket}'`);
} catch (err) {
  console.warn(`- storage list skipped (${err.message}); falling back to ${referencedKeys.size} URL(s) referenced in exported JSON.`);
}

const allKeys = [...new Set([...listedObjects.keys(), ...referencedKeys])].sort();
const mediaManifest = [];

for (const key of allKeys) {
  const safeRel = key.replace(/\\/g, '/').replace(/^\/+/, '');
  if (safeRel.includes('..')) {
    console.warn(`  Skipping unsafe object path: ${key}`);
    continue;
  }
  const objectUrl = `${publicPrefix}${safeRel.split('/').map(encodeURIComponent).join('/')}`;
  const res = await fetch(objectUrl);
  if (!res.ok) {
    console.warn(`  WARNING: failed to download ${safeRel} (HTTP ${res.status})`);
    mediaManifest.push({ key: safeRel, source_url: objectUrl, error: `HTTP ${res.status}`, referenced: referencedKeys.has(safeRel) });
    continue;
  }
  const buf = Buffer.from(await res.arrayBuffer());
  const contentType = res.headers.get('content-type') || listedObjects.get(safeRel)?.mimetype || 'application/octet-stream';
  const localFile = path.join(mediaDir, safeRel);
  await fs.mkdir(path.dirname(localFile), { recursive: true });
  await fs.writeFile(localFile, buf);
  const digest = sha256(buf);
  mediaManifest.push({
    key: safeRel,
    source_url: objectUrl,
    local_path: path.join('media', safeRel).replace(/\\/g, '/'),
    size: buf.length,
    content_type: contentType.split(';')[0].trim(),
    sha256: digest,
    referenced: referencedKeys.has(safeRel),
  });
  console.log(`  downloaded ${safeRel} (${buf.length} bytes, ${contentType.split(';')[0].trim()})`);
}

const manifest = {
  exported_at: new Date().toISOString(),
  supabase_url: supabaseUrl,
  supabase_bucket: bucket,
  supabase_public_prefix: publicPrefix,
  counts: {
    projects: projects.length,
    drafts: draftsCount,
    settings_found: Boolean(settingsRow),
    media_total: mediaManifest.length,
    media_failed: mediaManifest.filter((m) => m.error).length,
  },
  media: mediaManifest,
};

await fs.writeFile(path.join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf8');
console.log(`\nExport complete. Review ${path.join(outDir, 'manifest.json')}`);
if (manifest.counts.media_failed > 0) {
  console.warn(`WARNING: ${manifest.counts.media_failed} media file(s) failed to download.`);
  process.exitCode = 1;
}
