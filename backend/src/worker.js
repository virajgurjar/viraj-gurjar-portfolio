/**
 * Cloudflare Worker API for viraj-gurjar-portfolio.
 * Persistent storage: Cloudflare D1 (SQLite) + Cloudflare R2 (media objects).
 * Owner-only CMS auth: PBKDF2-SHA256 password hash + D1-backed SHA-256 session tokens.
 */

import {
  ALLOWED_MEDIA_TYPES,
  DEFAULT_MAX_UPLOAD_BYTES,
  DUMMY_PASSWORD_HASH,
  LOGIN_MAX_FAILURES,
  LOGIN_WINDOW_MS,
  MAX_JSON_BODY_BYTES,
  MEDIA_KEY_RE,
  UUID_RE,
  buildSecurityHeaders,
  createSignedUploadToken,
  detectMediaSignature,
  extractOwnedMediaKey,
  randomToken,
  resolveCorsOrigin,
  sha256Hex,
  timingSafeEqualStrings,
  validateProjectPayload,
  validateSettingsPayload,
  verifyPassword,
  verifySignedUploadToken,
} from './lib/security.js';
import { createR2PresignedPutUrl } from './lib/r2-presign.js';

function jsonResponse(body, status, corsOrigin, { isPrivate = false, extraHeaders = {} } = {}) {
  const headers = buildSecurityHeaders(corsOrigin, { isPrivate });
  headers.set('Content-Type', 'application/json; charset=utf-8');
  for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v);
  return new Response(JSON.stringify(body), { status, headers });
}

function errorResponse(message, status, corsOrigin, extraHeaders = {}) {
  return jsonResponse({ error: message }, status, corsOrigin, { isPrivate: true, extraHeaders });
}

function mapProjectRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    title: row.title,
    description: row.description || '',
    category: row.category,
    video_url: row.video_url || null,
    thumbnail_url: row.thumbnail_url || null,
    external_url: row.external_url || null,
    published: Boolean(row.published),
    sort_order: Number(row.sort_order) || 0,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function parseSettingsContent(row) {
  if (!row || !row.content) return {};
  if (typeof row.content === 'string') {
    try {
      return JSON.parse(row.content);
    } catch {
      return {};
    }
  }
  return row.content;
}

function hasR2Bucket(env) {
  return Boolean(env.MEDIA_BUCKET && typeof env.MEDIA_BUCKET.put === 'function');
}

function getMaxUploadBytes(env) {
  const defaultLimit = hasR2Bucket(env) ? DEFAULT_MAX_UPLOAD_BYTES : 1024 * 1024;
  const parsed = Number(env.MAX_UPLOAD_BYTES);
  if (!Number.isFinite(parsed) || parsed <= 0) return defaultLimit;
  return hasR2Bucket(env) ? Math.min(parsed, 100 * 1024 * 1024) : Math.min(parsed, 1024 * 1024);
}

function normalizeBlobBytes(raw) {
  if (!raw) return null;
  if (raw instanceof Uint8Array) return raw;
  if (raw instanceof ArrayBuffer) return new Uint8Array(raw);
  if (ArrayBuffer.isView(raw)) return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  if (Array.isArray(raw)) return Uint8Array.from(raw);
  return null;
}

async function storagePut(env, key, buffer, contentType) {
  if (hasR2Bucket(env)) {
    await env.MEDIA_BUCKET.put(key, buffer, { httpMetadata: { contentType } });
    return;
  }
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  const digest = await sha256Hex(bytes);
  const etag = `"${digest.slice(0, 16)}"`;
  await env.DB.prepare(
    `INSERT OR REPLACE INTO media_blobs (object_key, content_type, size, data, etag, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  )
    .bind(key, contentType, bytes.byteLength, bytes, etag, new Date().toISOString())
    .run();
}

async function storageHead(env, key) {
  if (hasR2Bucket(env)) {
    return env.MEDIA_BUCKET.head(key);
  }
  const row = await env.DB.prepare(
    'SELECT content_type, size, etag FROM media_blobs WHERE object_key = ? LIMIT 1',
  )
    .bind(key)
    .first();
  if (!row) return null;
  return {
    size: Number(row.size || 0),
    httpMetadata: { contentType: row.content_type },
    etag: row.etag,
  };
}

async function storageGet(env, key, { range } = {}) {
  if (hasR2Bucket(env)) {
    return env.MEDIA_BUCKET.get(key, range ? { range } : undefined);
  }
  const row = await env.DB.prepare(
    'SELECT content_type, size, etag, data FROM media_blobs WHERE object_key = ? LIMIT 1',
  )
    .bind(key)
    .first();
  if (!row) return null;
  const full = normalizeBlobBytes(row.data);
  if (!full) return null;
  const offset = range?.offset ?? 0;
  const length = range?.length ?? full.byteLength - offset;
  const slice = full.slice(offset, offset + length);
  return {
    size: full.byteLength,
    httpMetadata: { contentType: row.content_type },
    etag: row.etag,
    body: slice,
    async arrayBuffer() {
      return slice.buffer.slice(slice.byteOffset, slice.byteOffset + slice.byteLength);
    },
  };
}

async function storageDelete(env, key) {
  if (hasR2Bucket(env)) {
    await env.MEDIA_BUCKET.delete(key);
    return;
  }
  await env.DB.prepare('DELETE FROM media_blobs WHERE object_key = ?').bind(key).run();
}

function getPublicMediaBaseUrl(env, requestUrl) {
  const configured = String(env.PUBLIC_MEDIA_BASE_URL || '').trim().replace(/\/+$/, '');
  if (configured && !configured.includes('REPLACE_WITH_')) return configured;
  return `${requestUrl.origin}/media`;
}

function getSessionTtlMs(env) {
  const hours = Number(env.SESSION_TTL_HOURS);
  const clamped = Number.isFinite(hours) && hours > 0 ? Math.min(hours, 168) : 12;
  return clamped * 60 * 60 * 1000;
}

function extractBearerToken(request) {
  const auth = request.headers.get('Authorization') || '';
  const match = auth.match(/^Bearer\s+([A-Za-z0-9_-]{20,256})$/);
  return match ? match[1] : '';
}

async function readJsonBody(request) {
  const contentLength = Number(request.headers.get('Content-Length') || 0);
  if (contentLength > MAX_JSON_BODY_BYTES) {
    return { error: 'Request body is too large.', status: 413 };
  }
  const text = await request.text();
  if (text.length > MAX_JSON_BODY_BYTES) {
    return { error: 'Request body is too large.', status: 413 };
  }
  if (!text) return { data: {} };
  try {
    return { data: JSON.parse(text) };
  } catch {
    return { error: 'Invalid JSON body.', status: 400 };
  }
}

async function requireAdminSession(request, env) {
  const token = extractBearerToken(request);
  if (!token) return { ok: false, status: 401, error: 'Authentication required.' };
  const tokenHash = await sha256Hex(token);
  const nowIso = new Date().toISOString();
  const session = await env.DB.prepare(
    'SELECT token_hash, email, expires_at, revoked_at FROM admin_sessions WHERE token_hash = ? LIMIT 1',
  )
    .bind(tokenHash)
    .first();

  if (!session || session.revoked_at || session.expires_at <= nowIso) {
    return { ok: false, status: 401, error: 'Session is invalid or expired.' };
  }
  const ownerEmail = String(env.OWNER_EMAIL || '').trim().toLowerCase();
  if (!ownerEmail || String(session.email || '').toLowerCase() !== ownerEmail) {
    return { ok: false, status: 403, error: 'This account is not authorized for the portfolio admin panel.' };
  }
  return { ok: true, tokenHash, email: session.email, expiresAt: session.expires_at };
}

async function getLoginRateLimitKey(request, email) {
  const ip = request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() || 'unknown';
  return sha256Hex(`${ip}|${email}`);
}

async function checkRateLimit(env, key, nowMs) {
  const row = await env.DB.prepare(
    'SELECT count, window_start, locked_until FROM login_attempts WHERE key = ? LIMIT 1',
  )
    .bind(key)
    .first();
  if (!row) return { blocked: false };
  if (row.locked_until && Date.parse(row.locked_until) > nowMs) {
    const retryAfter = Math.max(1, Math.ceil((Date.parse(row.locked_until) - nowMs) / 1000));
    return { blocked: true, retryAfter };
  }
  return { blocked: false, row };
}

async function recordLoginFailure(env, key, nowMs) {
  const nowIso = new Date(nowMs).toISOString();
  const row = await env.DB.prepare(
    'SELECT count, window_start FROM login_attempts WHERE key = ? LIMIT 1',
  )
    .bind(key)
    .first();
  let count = 1;
  let windowStart = nowIso;
  if (row && nowMs - Date.parse(row.window_start) < LOGIN_WINDOW_MS) {
    count = Number(row.count || 0) + 1;
    windowStart = row.window_start;
  }
  const lockedUntil = count >= LOGIN_MAX_FAILURES ? new Date(nowMs + LOGIN_WINDOW_MS).toISOString() : null;
  await env.DB.prepare(
    `INSERT INTO login_attempts (key, count, window_start, locked_until)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET count = excluded.count, window_start = excluded.window_start, locked_until = excluded.locked_until`,
  )
    .bind(key, count, windowStart, lockedUntil)
    .run();
}

async function clearLoginFailures(env, key) {
  await env.DB.prepare('DELETE FROM login_attempts WHERE key = ?').bind(key).run();
}

async function isMediaUrlStillReferenced(env, url, { excludeProjectId = null } = {}) {
  if (!url) return false;
  const projectQuery = excludeProjectId
    ? env.DB.prepare(
        'SELECT 1 AS found FROM projects WHERE id != ? AND (video_url = ? OR thumbnail_url = ? OR external_url = ?) LIMIT 1',
      ).bind(excludeProjectId, url, url, url)
    : env.DB.prepare(
        'SELECT 1 AS found FROM projects WHERE video_url = ? OR thumbnail_url = ? OR external_url = ? LIMIT 1',
      ).bind(url, url, url);
  const projectHit = await projectQuery.first();
  if (projectHit) return true;

  const settingsRow = await env.DB.prepare('SELECT content FROM portfolio_settings WHERE id = ? LIMIT 1')
    .bind('main')
    .first();
  const settings = parseSettingsContent(settingsRow);
  return settings.profile_image_url === url;
}

async function tryCleanupOrphanMedia(env, urls, publicMediaBaseUrl) {
  const uniqueUrls = [...new Set(urls.filter(Boolean))];
  for (const url of uniqueUrls) {
    const key = extractOwnedMediaKey(url, publicMediaBaseUrl);
    if (!key) continue;
    const stillUsed = await isMediaUrlStillReferenced(env, url);
    if (stillUsed) continue;
    await storageDelete(env, key);
    await env.DB.prepare(
      'UPDATE media_uploads SET status = ? WHERE object_key = ?',
    )
      .bind('deleted', key)
      .run();
  }
}

async function verifyStoredMediaObject(env, objectKey, expectedContentType, maxBytes) {
  const obj = await storageGet(env, objectKey, { range: { offset: 0, length: 32 } });
  if (!obj) return { ok: false, error: 'Uploaded file was not found in storage.' };
  const totalSize = Number(obj.size || 0);
  if (totalSize <= 0 || totalSize > maxBytes) {
    await storageDelete(env, objectKey);
    return { ok: false, error: 'Uploaded file is empty or exceeds the upload size limit.' };
  }
  const header = new Uint8Array(await obj.arrayBuffer());
  const detected = detectMediaSignature(header);
  if (!detected || detected !== expectedContentType) {
    await storageDelete(env, objectKey);
    return { ok: false, error: 'File contents do not match the declared supported media type.' };
  }
  return { ok: true, size: totalSize, contentType: detected };
}

function parseRangeHeader(rangeHeader, totalSize) {
  if (!rangeHeader || !rangeHeader.startsWith('bytes=')) return null;
  const spec = rangeHeader.slice(6).split(',')[0].trim();
  const match = spec.match(/^(\d*)-(\d*)$/);
  if (!match || (match[1] === '' && match[2] === '')) return null;
  let start;
  let end;
  if (match[1] === '') {
    const suffix = Number(match[2]);
    if (!Number.isInteger(suffix) || suffix <= 0) return null;
    start = Math.max(0, totalSize - suffix);
    end = totalSize - 1;
  } else {
    start = Number(match[1]);
    end = match[2] === '' ? totalSize - 1 : Number(match[2]);
  }
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || start > end || start >= totalSize) {
    return { invalid: true };
  }
  return { start, end: Math.min(end, totalSize - 1) };
}

async function handlePublicMediaGet(request, env, key, corsOrigin) {
  if (!MEDIA_KEY_RE.test(key)) return errorResponse('Not found.', 404, corsOrigin);
  const uploadMeta = await env.DB.prepare(
    'SELECT status, expected_content_type FROM media_uploads WHERE object_key = ? LIMIT 1',
  )
    .bind(key)
    .first();
  if (uploadMeta && uploadMeta.status !== 'confirmed') {
    return errorResponse('Media file is not available.', 404, corsOrigin);
  }

  const head = await storageHead(env, key);
  if (!head) return errorResponse('Media file not found.', 404, corsOrigin);

  const totalSize = Number(head.size || 0);
  const contentType = head.httpMetadata?.contentType || uploadMeta?.expected_content_type || 'application/octet-stream';
  const baseHeaders = buildSecurityHeaders(corsOrigin, { isPrivate: false });
  baseHeaders.set('Content-Type', contentType);
  baseHeaders.set('Accept-Ranges', 'bytes');
  baseHeaders.set('Cache-Control', 'public, max-age=31536000, immutable');
  if (head.etag) baseHeaders.set('ETag', head.etag);

  const rangeHeader = request.headers.get('Range');
  const parsedRange = parseRangeHeader(rangeHeader, totalSize);
  if (parsedRange?.invalid) {
    baseHeaders.set('Content-Range', `bytes */${totalSize}`);
    return new Response(null, { status: 416, headers: baseHeaders });
  }

  if (parsedRange) {
    const length = parsedRange.end - parsedRange.start + 1;
    const obj = await storageGet(env, key, { range: { offset: parsedRange.start, length } });
    if (!obj) return errorResponse('Media file not found.', 404, corsOrigin);
    baseHeaders.set('Content-Range', `bytes ${parsedRange.start}-${parsedRange.end}/${totalSize}`);
    baseHeaders.set('Content-Length', String(length));
    return new Response(obj.body, { status: 206, headers: baseHeaders });
  }

  const obj = await storageGet(env, key);
  if (!obj) return errorResponse('Media file not found.', 404, corsOrigin);
  baseHeaders.set('Content-Length', String(totalSize));
  return new Response(obj.body, { status: 200, headers: baseHeaders });
}

export async function handleRequest(request, env) {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const corsOrigin = resolveCorsOrigin(request, env);
  const requestOriginHeader = request.headers.get('Origin');

  // Strict origin check on state-changing browser requests.
  if (requestOriginHeader && !corsOrigin && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    return errorResponse('Origin not allowed.', 403, '');
  }

  if (method === 'OPTIONS') {
    const headers = buildSecurityHeaders(corsOrigin, { isPrivate: true });
    return new Response(null, { status: 204, headers });
  }

  const path = url.pathname.replace(/\/+$/, '') || '/';
  const publicMediaBaseUrl = getPublicMediaBaseUrl(env, url);

  // Health check (no secrets exposed)
  if (method === 'GET' && path === '/api/health') {
    return jsonResponse({ ok: true, service: 'viraj-portfolio-api' }, 200, corsOrigin);
  }

  // Public media streaming fallback (supports video Range requests)
  if (method === 'GET' && path.startsWith('/media/')) {
    const key = path.slice('/media/'.length);
    return handlePublicMediaGet(request, env, key, corsOrigin);
  }

  // Public portfolio bundle (settings + published projects only)
  if (method === 'GET' && path === '/api/portfolio') {
    const [settingsRow, projectsResult] = await Promise.all([
      env.DB.prepare('SELECT content FROM portfolio_settings WHERE id = ? LIMIT 1').bind('main').first(),
      env.DB.prepare(
        `SELECT id, title, description, category, video_url, thumbnail_url, external_url, published, sort_order, created_at, updated_at
         FROM projects
         WHERE published = 1
         ORDER BY sort_order ASC, created_at DESC`,
      ).all(),
    ]);
    return jsonResponse(
      {
        settings: parseSettingsContent(settingsRow),
        projects: (projectsResult.results || []).map(mapProjectRow),
      },
      200,
      corsOrigin,
    );
  }

  // Public settings
  if (method === 'GET' && path === '/api/settings') {
    const row = await env.DB.prepare('SELECT content FROM portfolio_settings WHERE id = ? LIMIT 1')
      .bind('main')
      .first();
    return jsonResponse({ settings: parseSettingsContent(row) }, 200, corsOrigin);
  }

  // Public single published project by UUID
  if (method === 'GET' && path.startsWith('/api/projects/')) {
    const id = path.slice('/api/projects/'.length);
    if (!UUID_RE.test(id)) return errorResponse('Project not found.', 404, corsOrigin);
    const row = await env.DB.prepare(
      `SELECT id, title, description, category, video_url, thumbnail_url, external_url, published, sort_order, created_at, updated_at
       FROM projects
       WHERE id = ? AND published = 1
       LIMIT 1`,
    )
      .bind(id)
      .first();
    if (!row) return errorResponse('Project not found.', 404, corsOrigin);
    return jsonResponse({ project: mapProjectRow(row) }, 200, corsOrigin);
  }

  // Auth: login (owner-only, rate-limited, no public signup route)
  if (method === 'POST' && path === '/api/auth/login') {
    const parsed = await readJsonBody(request);
    if (parsed.error) return errorResponse(parsed.error, parsed.status, corsOrigin);

    const email = String(parsed.data?.email || '').trim().toLowerCase();
    const password = String(parsed.data?.password || '');
    if (!email || password.length < 8 || password.length > 256) {
      return errorResponse('Invalid email or password.', 400, corsOrigin);
    }

    const ownerEmail = String(env.OWNER_EMAIL || '').trim().toLowerCase();
    const passwordHash = String(env.OWNER_PASSWORD_HASH || '');
    if (!ownerEmail || !passwordHash) {
      return errorResponse('Server authentication is not configured.', 503, corsOrigin);
    }

    const nowMs = Date.now();
    const rateKey = await getLoginRateLimitKey(request, email);
    const rateStatus = await checkRateLimit(env, rateKey, nowMs);
    if (rateStatus.blocked) {
      return errorResponse(
        'Too many failed sign-in attempts. Please wait and try again.',
        429,
        corsOrigin,
        { 'Retry-After': String(rateStatus.retryAfter) },
      );
    }

    const emailMatches = timingSafeEqualStrings(email, ownerEmail);
    const passwordOk = await verifyPassword(password, emailMatches ? passwordHash : DUMMY_PASSWORD_HASH);
    if (!emailMatches || !passwordOk) {
      await recordLoginFailure(env, rateKey, nowMs);
      return errorResponse('Sign-in failed. Check your email and password.', 401, corsOrigin);
    }

    await clearLoginFailures(env, rateKey);

    const token = randomToken(32);
    const tokenHash = await sha256Hex(token);
    const createdAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + getSessionTtlMs(env)).toISOString();
    const userAgent = (request.headers.get('User-Agent') || '').slice(0, 240);

    await env.DB.prepare(
      'INSERT INTO admin_sessions (token_hash, email, created_at, expires_at, user_agent) VALUES (?, ?, ?, ?, ?)',
    )
      .bind(tokenHash, ownerEmail, createdAt, expiresAt, userAgent)
      .run();

    // Opportunistic expired session cleanup
    await env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?').bind(createdAt).run();

    return jsonResponse(
      {
        token,
        expires_at: expiresAt,
        user: { email: ownerEmail, role: 'admin' },
      },
      200,
      corsOrigin,
      { isPrivate: true },
    );
  }

  // Auth: server-verified session check
  if (method === 'GET' && path === '/api/auth/me') {
    const auth = await requireAdminSession(request, env);
    if (!auth.ok) return errorResponse(auth.error, auth.status, corsOrigin);
    return jsonResponse(
      {
        authenticated: true,
        user: { email: auth.email, role: 'admin' },
        expires_at: auth.expiresAt,
      },
      200,
      corsOrigin,
      { isPrivate: true },
    );
  }

  // Auth: logout (revokes session token server-side)
  if (method === 'POST' && path === '/api/auth/logout') {
    const token = extractBearerToken(request);
    if (token) {
      const tokenHash = await sha256Hex(token);
      await env.DB.prepare('UPDATE admin_sessions SET revoked_at = ? WHERE token_hash = ?')
        .bind(new Date().toISOString(), tokenHash)
        .run();
    }
    return jsonResponse({ ok: true }, 200, corsOrigin, { isPrivate: true });
  }

  // Signed direct Worker upload endpoint (used for local dev or when R2 S3 presign keys are unset)
  if (method === 'PUT' && path.startsWith('/api/admin/media/direct/')) {
    const token = path.slice('/api/admin/media/direct/'.length);
    const claims = await verifySignedUploadToken(String(env.SESSION_SIGNING_SECRET || ''), token);
    if (!claims) return errorResponse('Invalid or expired upload token.', 401, corsOrigin);

    const maxBytes = getMaxUploadBytes(env);
    const declaredLength = Number(request.headers.get('Content-Length') || 0);
    if (declaredLength > maxBytes) {
      return errorResponse(
        hasR2Bucket(env) ? 'File exceeds the 100 MB upload limit.' : 'Image exceeds the 1 MB D1 storage limit.',
        413,
        corsOrigin,
      );
    }

    const uploadRecord = await env.DB.prepare(
      'SELECT object_key, expected_content_type, status, expires_at FROM media_uploads WHERE object_key = ? LIMIT 1',
    )
      .bind(claims.key)
      .first();
    if (!uploadRecord || uploadRecord.status !== 'pending' || uploadRecord.expires_at <= new Date().toISOString()) {
      return errorResponse('Upload request is no longer valid.', 409, corsOrigin);
    }

    const buffer = await request.arrayBuffer();
    if (buffer.byteLength <= 0 || buffer.byteLength > maxBytes) {
      return errorResponse(
        hasR2Bucket(env) ? 'File must be non-empty and smaller than 100 MB.' : 'Image must be non-empty and smaller than 1 MB.',
        400,
        corsOrigin,
      );
    }
    const detected = detectMediaSignature(new Uint8Array(buffer.slice(0, 32)));
    if (!detected || detected !== uploadRecord.expected_content_type) {
      return errorResponse('File contents do not match the declared supported media type.', 400, corsOrigin);
    }

    await storagePut(env, claims.key, buffer, detected);
    const confirmedAt = new Date().toISOString();
    await env.DB.prepare(
      'UPDATE media_uploads SET status = ?, confirmed_at = ?, expected_size = ? WHERE object_key = ?',
    )
      .bind('confirmed', confirmedAt, buffer.byteLength, claims.key)
      .run();

    const spec = ALLOWED_MEDIA_TYPES[detected];
    return jsonResponse(
      {
        key: claims.key,
        url: `${publicMediaBaseUrl}/${claims.key}`,
        content_type: detected,
        size: buffer.byteLength,
        is_image: Boolean(spec?.isImage),
      },
      200,
      corsOrigin,
      { isPrivate: true },
    );
  }

  // All remaining /api/admin/* endpoints strictly require an owner session.
  if (path.startsWith('/api/admin/')) {
    const auth = await requireAdminSession(request, env);
    if (!auth.ok) return errorResponse(auth.error, auth.status, corsOrigin);

    // GET /api/admin/projects
    if (method === 'GET' && path === '/api/admin/projects') {
      const result = await env.DB.prepare(
        `SELECT id, title, description, category, video_url, thumbnail_url, external_url, published, sort_order, created_at, updated_at
         FROM projects
         ORDER BY sort_order ASC, created_at DESC`,
      ).all();
      return jsonResponse(
        { projects: (result.results || []).map(mapProjectRow) },
        200,
        corsOrigin,
        { isPrivate: true },
      );
    }

    // POST /api/admin/projects
    if (method === 'POST' && path === '/api/admin/projects') {
      const parsed = await readJsonBody(request);
      if (parsed.error) return errorResponse(parsed.error, parsed.status, corsOrigin);
      const validated = validateProjectPayload(parsed.data, { partial: false });
      if (validated.error) return errorResponse(validated.error, 400, corsOrigin);

      const id = crypto.randomUUID();
      const nowIso = new Date().toISOString();
      const p = validated.data;
      await env.DB.prepare(
        `INSERT INTO projects (id, title, description, category, video_url, thumbnail_url, external_url, published, sort_order, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(id, p.title, p.description, p.category, p.video_url, p.thumbnail_url, p.external_url, p.published, p.sort_order, nowIso, nowIso)
        .run();

      const created = await env.DB.prepare('SELECT * FROM projects WHERE id = ? LIMIT 1').bind(id).first();
      return jsonResponse({ project: mapProjectRow(created) }, 201, corsOrigin, { isPrivate: true });
    }

    // PATCH /api/admin/projects/:id
    if (method === 'PATCH' && path.startsWith('/api/admin/projects/')) {
      const id = path.slice('/api/admin/projects/'.length);
      if (!UUID_RE.test(id)) return errorResponse('Invalid project ID.', 400, corsOrigin);
      const existing = await env.DB.prepare('SELECT * FROM projects WHERE id = ? LIMIT 1').bind(id).first();
      if (!existing) return errorResponse('Project not found.', 404, corsOrigin);

      const parsed = await readJsonBody(request);
      if (parsed.error) return errorResponse(parsed.error, parsed.status, corsOrigin);
      const validated = validateProjectPayload(parsed.data, { partial: true });
      if (validated.error) return errorResponse(validated.error, 400, corsOrigin);

      const merged = {
        title: existing.title,
        description: existing.description,
        category: existing.category,
        video_url: existing.video_url,
        thumbnail_url: existing.thumbnail_url,
        external_url: existing.external_url,
        published: existing.published,
        sort_order: existing.sort_order,
        ...validated.data,
      };
      const nowIso = new Date().toISOString();
      await env.DB.prepare(
        `UPDATE projects
         SET title = ?, description = ?, category = ?, video_url = ?, thumbnail_url = ?, external_url = ?, published = ?, sort_order = ?, updated_at = ?
         WHERE id = ?`,
      )
        .bind(
          merged.title,
          merged.description,
          merged.category,
          merged.video_url,
          merged.thumbnail_url,
          merged.external_url,
          merged.published,
          merged.sort_order,
          nowIso,
          id,
        )
        .run();

      const replacedUrls = [];
      if (existing.thumbnail_url && existing.thumbnail_url !== merged.thumbnail_url) replacedUrls.push(existing.thumbnail_url);
      if (existing.video_url && existing.video_url !== merged.video_url) replacedUrls.push(existing.video_url);
      await tryCleanupOrphanMedia(env, replacedUrls, publicMediaBaseUrl);

      const updated = await env.DB.prepare('SELECT * FROM projects WHERE id = ? LIMIT 1').bind(id).first();
      return jsonResponse({ project: mapProjectRow(updated) }, 200, corsOrigin, { isPrivate: true });
    }

    // DELETE /api/admin/projects/:id
    if (method === 'DELETE' && path.startsWith('/api/admin/projects/')) {
      const id = path.slice('/api/admin/projects/'.length);
      if (!UUID_RE.test(id)) return errorResponse('Invalid project ID.', 400, corsOrigin);
      const existing = await env.DB.prepare('SELECT * FROM projects WHERE id = ? LIMIT 1').bind(id).first();
      if (!existing) return errorResponse('Project not found.', 404, corsOrigin);

      await env.DB.prepare('DELETE FROM projects WHERE id = ?').bind(id).run();
      await tryCleanupOrphanMedia(env, [existing.thumbnail_url, existing.video_url], publicMediaBaseUrl);
      return jsonResponse({ ok: true, id }, 200, corsOrigin, { isPrivate: true });
    }

    // GET /api/admin/settings
    if (method === 'GET' && path === '/api/admin/settings') {
      const row = await env.DB.prepare('SELECT content, updated_at FROM portfolio_settings WHERE id = ? LIMIT 1')
        .bind('main')
        .first();
      return jsonResponse(
        { settings: parseSettingsContent(row), updated_at: row?.updated_at || null },
        200,
        corsOrigin,
        { isPrivate: true },
      );
    }

    // PUT /api/admin/settings
    if (method === 'PUT' && path === '/api/admin/settings') {
      const parsed = await readJsonBody(request);
      if (parsed.error) return errorResponse(parsed.error, parsed.status, corsOrigin);
      const validated = validateSettingsPayload(parsed.data);
      if (validated.error) return errorResponse(validated.error, 400, corsOrigin);

      const prevRow = await env.DB.prepare('SELECT content FROM portfolio_settings WHERE id = ? LIMIT 1')
        .bind('main')
        .first();
      const prevContent = parseSettingsContent(prevRow);
      const nowIso = new Date().toISOString();

      await env.DB.prepare(
        `INSERT INTO portfolio_settings (id, content, updated_at)
         VALUES ('main', ?, ?)
         ON CONFLICT(id) DO UPDATE SET content = excluded.content, updated_at = excluded.updated_at`,
      )
        .bind(JSON.stringify(validated.data), nowIso)
        .run();

      if (prevContent.profile_image_url && prevContent.profile_image_url !== validated.data.profile_image_url) {
        await tryCleanupOrphanMedia(env, [prevContent.profile_image_url], publicMediaBaseUrl);
      }

      return jsonResponse(
        { settings: validated.data, updated_at: nowIso },
        200,
        corsOrigin,
        { isPrivate: true },
      );
    }

    // POST /api/admin/media/upload-url
    if (method === 'POST' && path === '/api/admin/media/upload-url') {
      const parsed = await readJsonBody(request);
      if (parsed.error) return errorResponse(parsed.error, parsed.status, corsOrigin);

      const contentType = String(parsed.data?.content_type || '').trim().toLowerCase();
      const size = Number(parsed.data?.size || 0);
      const spec = ALLOWED_MEDIA_TYPES[contentType];
      if (!spec) {
        return errorResponse('Unsupported media type. Use JPEG, PNG, WebP, AVIF, MP4, or WebM.', 400, corsOrigin);
      }
      if (!hasR2Bucket(env) && !spec.isImage) {
        return errorResponse(
          'Video file uploads require R2 storage. Link videos from YouTube, Instagram, or an external HTTPS host.',
          400,
          corsOrigin,
        );
      }
      const maxBytes = getMaxUploadBytes(env);
      if (!Number.isFinite(size) || size <= 0 || size > maxBytes) {
        return errorResponse(
          hasR2Bucket(env)
            ? 'Choose a non-empty file smaller than 100 MB.'
            : 'Choose a non-empty image smaller than 1 MB (D1 image storage mode).',
          400,
          corsOrigin,
        );
      }

      const key = `${crypto.randomUUID()}.${spec.extension}`;
      const now = new Date();
      const expiresAt = new Date(now.getTime() + 10 * 60 * 1000).toISOString();
      await env.DB.prepare(
        `INSERT INTO media_uploads (object_key, expected_content_type, expected_size, extension, status, created_at, expires_at)
         VALUES (?, ?, ?, ?, 'pending', ?, ?)`,
      )
        .bind(key, contentType, Math.floor(size), spec.extension, now.toISOString(), expiresAt)
        .run();

      const hasPresignConfig =
        hasR2Bucket(env) &&
        env.R2_ACCOUNT_ID &&
        env.R2_ACCESS_KEY_ID &&
        env.R2_SECRET_ACCESS_KEY &&
        env.R2_BUCKET_NAME;

      if (hasPresignConfig) {
        const presigned = await createR2PresignedPutUrl({
          accountId: env.R2_ACCOUNT_ID,
          accessKeyId: env.R2_ACCESS_KEY_ID,
          secretAccessKey: env.R2_SECRET_ACCESS_KEY,
          bucketName: env.R2_BUCKET_NAME,
          objectKey: key,
          contentType,
          expiresInSeconds: 600,
          now,
        });
        return jsonResponse(
          {
            mode: 'presigned',
            key,
            upload_url: presigned.uploadUrl,
            headers: presigned.headers,
            public_url: `${publicMediaBaseUrl}/${key}`,
            is_image: spec.isImage,
            requires_confirm: true,
            expires_at: presigned.expiresAt,
          },
          200,
          corsOrigin,
          { isPrivate: true },
        );
      }

      const secret = String(env.SESSION_SIGNING_SECRET || '');
      if (!secret) {
        return errorResponse('Upload signing secret is not configured on the server.', 503, corsOrigin);
      }
      const uploadToken = await createSignedUploadToken(secret, {
        key,
        contentType,
        exp: now.getTime() + 10 * 60 * 1000,
      });
      return jsonResponse(
        {
          mode: 'direct',
          key,
          upload_url: `${url.origin}/api/admin/media/direct/${uploadToken}`,
          headers: { 'Content-Type': contentType },
          public_url: `${publicMediaBaseUrl}/${key}`,
          is_image: spec.isImage,
          requires_confirm: false,
          expires_at: expiresAt,
        },
        200,
        corsOrigin,
        { isPrivate: true },
      );
    }

    // POST /api/admin/media/confirm (validates R2 object magic bytes after presigned PUT)
    if (method === 'POST' && path === '/api/admin/media/confirm') {
      const parsed = await readJsonBody(request);
      if (parsed.error) return errorResponse(parsed.error, parsed.status, corsOrigin);
      const key = String(parsed.data?.key || '').trim();
      if (!MEDIA_KEY_RE.test(key)) return errorResponse('Invalid media key.', 400, corsOrigin);

      const record = await env.DB.prepare(
        'SELECT object_key, expected_content_type, status, expires_at FROM media_uploads WHERE object_key = ? LIMIT 1',
      )
        .bind(key)
        .first();
      if (!record || record.status === 'deleted') {
        return errorResponse('Upload record not found.', 404, corsOrigin);
      }
      if (record.status === 'confirmed') {
        const spec = ALLOWED_MEDIA_TYPES[record.expected_content_type];
        return jsonResponse(
          { key, url: `${publicMediaBaseUrl}/${key}`, is_image: Boolean(spec?.isImage) },
          200,
          corsOrigin,
          { isPrivate: true },
        );
      }

      const check = await verifyStoredMediaObject(env, key, record.expected_content_type, getMaxUploadBytes(env));
      if (!check.ok) {
        await env.DB.prepare('UPDATE media_uploads SET status = ? WHERE object_key = ?')
          .bind('deleted', key)
          .run();
        return errorResponse(check.error, 400, corsOrigin);
      }

      await env.DB.prepare(
        'UPDATE media_uploads SET status = ?, confirmed_at = ?, expected_size = ? WHERE object_key = ?',
      )
        .bind('confirmed', new Date().toISOString(), check.size, key)
        .run();

      const spec = ALLOWED_MEDIA_TYPES[check.contentType];
      return jsonResponse(
        {
          key,
          url: `${publicMediaBaseUrl}/${key}`,
          content_type: check.contentType,
          size: check.size,
          is_image: Boolean(spec?.isImage),
        },
        200,
        corsOrigin,
        { isPrivate: true },
      );
    }

    // DELETE /api/admin/media (explicit manual cleanup of unreferenced owned media)
    if (method === 'DELETE' && path === '/api/admin/media') {
      const parsed = await readJsonBody(request);
      if (parsed.error) return errorResponse(parsed.error, parsed.status, corsOrigin);
      const key = String(parsed.data?.key || '').trim();
      if (!MEDIA_KEY_RE.test(key)) return errorResponse('Invalid media key.', 400, corsOrigin);
      const mediaUrl = `${publicMediaBaseUrl}/${key}`;
      if (await isMediaUrlStillReferenced(env, mediaUrl)) {
        return errorResponse('Media file is still referenced by a project or profile settings.', 409, corsOrigin);
      }
      await storageDelete(env, key);
      await env.DB.prepare('UPDATE media_uploads SET status = ? WHERE object_key = ?').bind('deleted', key).run();
      return jsonResponse({ ok: true, key }, 200, corsOrigin, { isPrivate: true });
    }
  }

  return errorResponse('Not found.', 404, corsOrigin);
}

export default {
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch (error) {
      console.error('Unhandled API error:', error);
      const corsOrigin = resolveCorsOrigin(request, env);
      return errorResponse('Internal server error.', 500, corsOrigin);
    }
  },
};
