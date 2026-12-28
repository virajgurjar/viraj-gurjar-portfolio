import assert from 'node:assert/strict';
import test from 'node:test';
import { handleRequest } from '../src/worker.js';
import { detectMediaSignature, hashPassword, verifyPassword } from '../src/lib/security.js';
import { createR2PresignedPutUrl } from '../src/lib/r2-presign.js';

/** Minimal in-memory SQLite-like fake implementing the D1 query surface used by worker.js. */
function createFakeD1() {
  const tables = {
    projects: new Map(),
    portfolio_settings: new Map(),
    admin_sessions: new Map(),
    login_attempts: new Map(),
    media_uploads: new Map(),
    media_blobs: new Map(),
  };

  function sortProjects(rows) {
    return [...rows].sort((a, b) => {
      if (a.sort_order !== b.sort_order) return a.sort_order - b.sort_order;
      return String(b.created_at).localeCompare(String(a.created_at));
    });
  }

  function exec(sql, params) {
    const q = sql.replace(/\s+/g, ' ').trim();

    if (q.startsWith('SELECT content FROM portfolio_settings WHERE id = ?')) {
      return { one: tables.portfolio_settings.get(params[0]) || null };
    }
    if (q.startsWith('SELECT content, updated_at FROM portfolio_settings WHERE id = ?')) {
      return { one: tables.portfolio_settings.get(params[0]) || null };
    }
    if (q.startsWith('INSERT INTO portfolio_settings')) {
      const [content, updated_at] = params;
      tables.portfolio_settings.set('main', { id: 'main', content, updated_at });
      return { ok: true };
    }

    if (q.includes('FROM projects WHERE published = 1 ORDER BY')) {
      const rows = sortProjects([...tables.projects.values()].filter((r) => r.published === 1));
      return { all: rows };
    }
    if (q.includes('FROM projects ORDER BY sort_order ASC')) {
      return { all: sortProjects([...tables.projects.values()]) };
    }
    if (q.includes('FROM projects WHERE id = ? AND published = 1')) {
      const row = tables.projects.get(params[0]);
      return { one: row && row.published === 1 ? row : null };
    }
    if (q.startsWith('SELECT * FROM projects WHERE id = ?')) {
      return { one: tables.projects.get(params[0]) || null };
    }
    if (q.startsWith('SELECT 1 AS found FROM projects WHERE id != ?')) {
      const [excludeId, v, t, e] = params;
      const found = [...tables.projects.values()].some(
        (r) => r.id !== excludeId && (r.video_url === v || r.thumbnail_url === t || r.external_url === e),
      );
      return { one: found ? { found: 1 } : null };
    }
    if (q.startsWith('SELECT 1 AS found FROM projects WHERE video_url = ?')) {
      const [v, t, e] = params;
      const found = [...tables.projects.values()].some(
        (r) => r.video_url === v || r.thumbnail_url === t || r.external_url === e,
      );
      return { one: found ? { found: 1 } : null };
    }
    if (q.startsWith('INSERT INTO projects')) {
      const [id, title, description, category, video_url, thumbnail_url, external_url, published, sort_order, created_at, updated_at] = params;
      tables.projects.set(id, { id, title, description, category, video_url, thumbnail_url, external_url, published, sort_order, created_at, updated_at });
      return { ok: true };
    }
    if (q.startsWith('UPDATE projects SET')) {
      const [title, description, category, video_url, thumbnail_url, external_url, published, sort_order, updated_at, id] = params;
      const prev = tables.projects.get(id);
      if (prev) {
        tables.projects.set(id, { ...prev, title, description, category, video_url, thumbnail_url, external_url, published, sort_order, updated_at });
      }
      return { ok: true };
    }
    if (q.startsWith('DELETE FROM projects WHERE id = ?')) {
      tables.projects.delete(params[0]);
      return { ok: true };
    }

    if (q.startsWith('SELECT token_hash, email, expires_at, revoked_at FROM admin_sessions')) {
      return { one: tables.admin_sessions.get(params[0]) || null };
    }
    if (q.startsWith('INSERT INTO admin_sessions')) {
      const [token_hash, email, created_at, expires_at, user_agent] = params;
      tables.admin_sessions.set(token_hash, { token_hash, email, created_at, expires_at, revoked_at: null, user_agent });
      return { ok: true };
    }
    if (q.startsWith('UPDATE admin_sessions SET revoked_at = ?')) {
      const [revoked_at, token_hash] = params;
      const row = tables.admin_sessions.get(token_hash);
      if (row) row.revoked_at = revoked_at;
      return { ok: true };
    }
    if (q.startsWith('DELETE FROM admin_sessions WHERE expires_at <= ?')) {
      const [cutoff] = params;
      for (const [k, v] of tables.admin_sessions.entries()) {
        if (v.expires_at <= cutoff) tables.admin_sessions.delete(k);
      }
      return { ok: true };
    }

    if (q.includes('FROM login_attempts WHERE key = ?')) {
      return { one: tables.login_attempts.get(params[0]) || null };
    }
    if (q.startsWith('INSERT INTO login_attempts')) {
      const [key, count, window_start, locked_until] = params;
      tables.login_attempts.set(key, { key, count, window_start, locked_until });
      return { ok: true };
    }
    if (q.startsWith('DELETE FROM login_attempts WHERE key = ?')) {
      tables.login_attempts.delete(params[0]);
      return { ok: true };
    }

    if (q.includes('FROM media_uploads WHERE object_key = ?')) {
      return { one: tables.media_uploads.get(params[0]) || null };
    }
    if (q.startsWith('INSERT INTO media_uploads')) {
      const [object_key, expected_content_type, expected_size, extension, created_at, expires_at] = params;
      tables.media_uploads.set(object_key, {
        object_key,
        expected_content_type,
        expected_size,
        extension,
        status: 'pending',
        created_at,
        expires_at,
        confirmed_at: null,
      });
      return { ok: true };
    }
    if (q.startsWith('UPDATE media_uploads SET status = ?, confirmed_at = ?, expected_size = ?')) {
      const [status, confirmed_at, expected_size, key] = params;
      const row = tables.media_uploads.get(key);
      if (row) Object.assign(row, { status, confirmed_at, expected_size });
      return { ok: true };
    }
    if (q.startsWith('UPDATE media_uploads SET status = ? WHERE object_key = ?')) {
      const [status, key] = params;
      const row = tables.media_uploads.get(key);
      if (row) row.status = status;
      return { ok: true };
    }

    if (q.startsWith('INSERT OR REPLACE INTO media_blobs')) {
      const [object_key, content_type, size, data, etag, created_at] = params;
      tables.media_blobs.set(object_key, { object_key, content_type, size, data: Array.from(data), etag, created_at });
      return { ok: true };
    }
    if (q.startsWith('SELECT content_type, size, etag FROM media_blobs')) {
      const row = tables.media_blobs.get(params[0]);
      return { one: row ? { content_type: row.content_type, size: row.size, etag: row.etag } : null };
    }
    if (q.startsWith('SELECT content_type, size, etag, data FROM media_blobs')) {
      return { one: tables.media_blobs.get(params[0]) || null };
    }
    if (q.startsWith('DELETE FROM media_blobs WHERE object_key = ?')) {
      tables.media_blobs.delete(params[0]);
      return { ok: true };
    }

    throw new Error(`Unsupported fake D1 query: ${q}`);
  }

  return {
    prepare(sql) {
      let params = [];
      const stmt = {
        bind(...values) {
          params = values;
          return stmt;
        },
        async first() {
          return exec(sql, params).one ?? null;
        },
        async all() {
          return { results: exec(sql, params).all ?? [] };
        },
        async run() {
          exec(sql, params);
          return { success: true };
        },
      };
      return stmt;
    },
    _tables: tables,
  };
}

function createFakeR2() {
  const objects = new Map();
  return {
    objects,
    async put(key, data, options = {}) {
      const buf = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      objects.set(key, {
        bytes: new Uint8Array(buf),
        httpMetadata: options.httpMetadata || {},
        etag: `"fake-${buf.length}"`,
      });
    },
    async head(key) {
      const obj = objects.get(key);
      if (!obj) return null;
      return { size: obj.bytes.length, httpMetadata: obj.httpMetadata, etag: obj.etag };
    },
    async get(key, options = {}) {
      const obj = objects.get(key);
      if (!obj) return null;
      const offset = options.range?.offset ?? 0;
      const length = options.range?.length ?? obj.bytes.length - offset;
      const slice = obj.bytes.slice(offset, offset + length);
      return {
        size: obj.bytes.length,
        httpMetadata: obj.httpMetadata,
        etag: obj.etag,
        body: slice,
        async arrayBuffer() {
          return slice.buffer.slice(slice.byteOffset, slice.byteOffset + slice.byteLength);
        },
      };
    },
    async delete(key) {
      objects.delete(key);
    },
  };
}

const VALID_PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 1, 2, 3, 4]);
const VALID_AVIF = new Uint8Array([0, 0, 0, 24, ...Buffer.from('ftypavif'), 0, 0, 0, 0, ...Buffer.from('avifmif1')]);
const VALID_MP4 = new Uint8Array([0, 0, 0, 24, ...Buffer.from('ftypisom'), 0, 0, 2, 0, ...Buffer.from('isommp41')]);
const VALID_WEBM = new Uint8Array([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81, 0x01]);
const SPOOFED_HTML = new TextEncoder().encode('<html><script>alert(1)</script></html>');

const OWNER_EMAIL = 'viraj.digitalsky360@gmail.com';
const OWNER_PASSWORD = 'Correct-Horse-Battery-Staple-99!';
const BASE_URL = 'https://api.staging.example.com';

async function createTestEnv(overrides = {}) {
  const passwordHash = await hashPassword(OWNER_PASSWORD, 10_000);
  return {
    DB: createFakeD1(),
    MEDIA_BUCKET: createFakeR2(),
    OWNER_EMAIL,
    OWNER_PASSWORD_HASH: passwordHash,
    SESSION_SIGNING_SECRET: 'test-signing-secret-must-be-long-and-random',
    ALLOWED_ORIGINS: 'https://virajgurjar.github.io,http://localhost:8000',
    PUBLIC_MEDIA_BASE_URL: `${BASE_URL}/media`,
    SESSION_TTL_HOURS: '12',
    MAX_UPLOAD_BYTES: String(100 * 1024 * 1024),
    ...overrides,
  };
}

async function req(env, path, { method = 'GET', body, token, origin, headers = {} } = {}) {
  const h = new Headers(headers);
  if (origin) h.set('Origin', origin);
  if (token) h.set('Authorization', `Bearer ${token}`);
  let payload = body;
  if (body && !(body instanceof Uint8Array) && !(body instanceof ArrayBuffer)) {
    h.set('Content-Type', 'application/json');
    payload = JSON.stringify(body);
  }
  const request = new Request(`${BASE_URL}${path}`, { method, headers: h, body: payload });
  return handleRequest(request, env);
}

test('password hashing roundtrips and rejects wrong password', async () => {
  const hash = await hashPassword('MyStrongPassword!123', 10_000);
  assert.match(hash, /^pbkdf2\$sha256\$10000\$/);
  assert.equal(await verifyPassword('MyStrongPassword!123', hash), true);
  assert.equal(await verifyPassword('WrongPassword!123', hash), false);
});

test('detectMediaSignature distinguishes AVIF from MP4 and rejects HTML', () => {
  assert.equal(detectMediaSignature(VALID_PNG), 'image/png');
  assert.equal(detectMediaSignature(VALID_AVIF), 'image/avif');
  assert.equal(detectMediaSignature(VALID_MP4), 'video/mp4');
  assert.equal(detectMediaSignature(VALID_WEBM), 'video/webm');
  assert.equal(detectMediaSignature(SPOOFED_HTML), null);
});

test('createR2PresignedPutUrl builds valid AWS SigV4 URL', async () => {
  const result = await createR2PresignedPutUrl({
    accountId: 'abc123',
    accessKeyId: 'AKIAEXAMPLE',
    secretAccessKey: 'SECRETEXAMPLE',
    bucketName: 'viraj-portfolio-media',
    objectKey: '11111111-1111-4111-8111-111111111111.mp4',
    contentType: 'video/mp4',
    expiresInSeconds: 600,
    now: new Date('2026-12-28T10:00:00.000Z'),
  });
  assert.match(result.uploadUrl, /^https:\/\/abc123\.r2\.cloudflarestorage\.com\/viraj-portfolio-media\/11111111-1111-4111-8111-111111111111\.mp4\?/);
  assert.match(result.uploadUrl, /X-Amz-Algorithm=AWS4-HMAC-SHA256/);
  assert.match(result.uploadUrl, /X-Amz-SignedHeaders=content-type%3Bhost/);
  assert.match(result.uploadUrl, /X-Amz-Signature=[0-9a-f]{64}$/);
});

test('auth enforces owner-only access, no signup, rate limiting, and server-side revocation', async () => {
  const env = await createTestEnv();

  // No public signup route
  assert.equal((await req(env, '/api/auth/signup', { method: 'POST', body: { email: 'a@b.com', password: 'password123' } })).status, 404);

  // Admin routes require auth
  assert.equal((await req(env, '/api/admin/projects')).status, 401);
  assert.equal((await req(env, '/api/admin/settings', { method: 'PUT', body: { about: 'hi' } })).status, 401);
  assert.equal((await req(env, '/api/auth/me')).status, 401);

  // Disallowed Origin rejected on state-changing requests
  assert.equal(
    (await req(env, '/api/auth/login', { method: 'POST', origin: 'https://evil.example', body: { email: OWNER_EMAIL, password: OWNER_PASSWORD } })).status,
    403,
  );

  // Wrong email rejected
  assert.equal(
    (await req(env, '/api/auth/login', { method: 'POST', body: { email: 'intruder@example.com', password: OWNER_PASSWORD } })).status,
    401,
  );

  // 5 consecutive failures trigger 429 rate limit
  for (let i = 0; i < 5; i += 1) {
    const res = await req(env, '/api/auth/login', { method: 'POST', body: { email: OWNER_EMAIL, password: 'wrong-password-123' } });
    assert.equal(res.status, 401);
  }
  const locked = await req(env, '/api/auth/login', { method: 'POST', body: { email: OWNER_EMAIL, password: OWNER_PASSWORD } });
  assert.equal(locked.status, 429);
  assert.ok(locked.headers.get('Retry-After'));

  // Fresh env: valid login, /me, logout revokes token
  const env2 = await createTestEnv();
  const loginRes = await req(env2, '/api/auth/login', {
    method: 'POST',
    origin: 'https://virajgurjar.github.io',
    body: { email: OWNER_EMAIL, password: OWNER_PASSWORD },
  });
  assert.equal(loginRes.status, 200);
  assert.equal(loginRes.headers.get('Access-Control-Allow-Origin'), 'https://virajgurjar.github.io');
  const loginData = await loginRes.json();
  assert.equal(loginData.user.role, 'admin');

  const meRes = await req(env2, '/api/auth/me', { token: loginData.token });
  assert.equal(meRes.status, 200);
  assert.equal((await meRes.json()).authenticated, true);

  assert.equal((await req(env2, '/api/auth/logout', { method: 'POST', token: loginData.token })).status, 200);
  assert.equal((await req(env2, '/api/auth/me', { token: loginData.token })).status, 401);
});

test('project CRUD, draft isolation, validation, and settings upsert work end-to-end', async () => {
  const env = await createTestEnv();
  const { token } = await (await req(env, '/api/auth/login', { method: 'POST', body: { email: OWNER_EMAIL, password: OWNER_PASSWORD } })).json();

  // Reject unsafe URLs & invalid category
  assert.equal((await req(env, '/api/admin/projects', { method: 'POST', token, body: { title: 'Bad', category: 'featured', video_url: 'javascript:alert(1)' } })).status, 400);
  assert.equal((await req(env, '/api/admin/projects', { method: 'POST', token, body: { title: 'Bad', category: 'featured', video_url: 'http://insecure.example/a.mp4' } })).status, 400);
  assert.equal((await req(env, '/api/admin/projects', { method: 'POST', token, body: { title: 'Bad', category: 'unknown' } })).status, 400);

  // Create draft project
  const draftRes = await req(env, '/api/admin/projects', {
    method: 'POST',
    token,
    body: { title: 'Secret Draft', description: 'WIP', category: 'featured', published: false, sort_order: 2 },
  });
  assert.equal(draftRes.status, 201);
  const { project: draft } = await draftRes.json();

  // Draft must be invisible publicly
  const pubList1 = await (await req(env, '/api/portfolio')).json();
  assert.equal(pubList1.projects.length, 0);
  assert.equal((await req(env, `/api/projects/${draft.id}`)).status, 404);
  assert.equal((await req(env, '/api/projects/not-a-uuid')).status, 404);

  // Publish draft
  const pubRes = await req(env, `/api/admin/projects/${draft.id}`, { method: 'PATCH', token, body: { published: true, sort_order: 1 } });
  assert.equal(pubRes.status, 200);
  assert.equal((await pubRes.json()).project.published, true);

  const pubList2 = await (await req(env, '/api/portfolio')).json();
  assert.equal(pubList2.projects.length, 1);
  assert.equal(pubList2.projects[0].title, 'Secret Draft');
  assert.equal((await req(env, `/api/projects/${draft.id}`)).status, 200);

  // Settings upsert & public read
  const settingsRes = await req(env, '/api/admin/settings', {
    method: 'PUT',
    token,
    body: {
      about: 'Updated editor bio',
      skills: ['Color grading', 'Sound design'],
      tools: ['DAVINCI RESOLVE'],
      education: [{ year: '2024', qualification: 'BA', institution: 'Test Uni' }],
      experience: [{ period: '2025', role: 'Editor', company: 'Studio', details: 'Reels' }],
      languages: ['Hindi', 'English'],
      email: 'viraj@example.com',
      phone: '+91 90000 00000',
      showreel: 'https://youtu.be/dQw4w9WgXcQ',
      instagram: 'https://instagram.com/viraj',
      youtube: 'https://youtube.com/@viraj',
      linkedin: '',
      location: 'Ahmedabad, India',
    },
  });
  assert.equal(settingsRes.status, 200);
  const pubAfter = await (await req(env, '/api/portfolio')).json();
  assert.equal(pubAfter.settings.about, 'Updated editor bio');
  assert.equal(pubAfter.settings.phone, '+91 90000 00000');

  // Bad settings URL rejected
  assert.equal((await req(env, '/api/admin/settings', { method: 'PUT', token, body: { about: 'ok', instagram: 'http://instagram.com/x' } })).status, 400);
});

test('media upload verifies magic bytes server-side, serves Range requests, and cleans up orphans safely', async () => {
  const env = await createTestEnv();
  const { token } = await (await req(env, '/api/auth/login', { method: 'POST', body: { email: OWNER_EMAIL, password: OWNER_PASSWORD } })).json();

  // Reject invalid MIME and >100 MB
  assert.equal((await req(env, '/api/admin/media/upload-url', { method: 'POST', token, body: { content_type: 'text/html', size: 100 } })).status, 400);
  assert.equal((await req(env, '/api/admin/media/upload-url', { method: 'POST', token, body: { content_type: 'video/mp4', size: 101 * 1024 * 1024 } })).status, 400);

  // Direct upload: spoofed HTML masquerading as PNG is rejected
  const badSlot = await (await req(env, '/api/admin/media/upload-url', { method: 'POST', token, body: { content_type: 'image/png', size: SPOOFED_HTML.length } })).json();
  const badPath = new URL(badSlot.upload_url).pathname;
  const badDirectRes = await req(env, badPath, { method: 'PUT', body: SPOOFED_HTML });
  assert.equal(badDirectRes.status, 400);
  assert.equal(env.MEDIA_BUCKET.objects.has(badSlot.key), false);

  // Direct upload: valid PNG succeeds
  const slot = await (await req(env, '/api/admin/media/upload-url', { method: 'POST', token, body: { content_type: 'image/png', size: VALID_PNG.length } })).json();
  assert.equal(slot.mode, 'direct');
  const uploadRes = await req(env, new URL(slot.upload_url).pathname, { method: 'PUT', body: VALID_PNG });
  assert.equal(uploadRes.status, 200);
  const uploaded = await uploadRes.json();

  // Serve media + HTTP Range request
  const getFull = await req(env, `/media/${slot.key}`);
  assert.equal(getFull.status, 200);
  assert.equal(getFull.headers.get('Content-Type'), 'image/png');
  assert.equal(getFull.headers.get('X-Content-Type-Options'), 'nosniff');

  const getRange = await req(env, `/media/${slot.key}`, { headers: { Range: 'bytes=0-3' } });
  assert.equal(getRange.status, 206);
  assert.equal(getRange.headers.get('Content-Range'), `bytes 0-3/${VALID_PNG.length}`);
  assert.equal((await getRange.arrayBuffer()).byteLength, 4);

  // Shared media survives deleting one of two referencing projects; unreferenced media is deleted.
  const p1 = (await (await req(env, '/api/admin/projects', { method: 'POST', token, body: { title: 'P1', thumbnail_url: uploaded.url, published: true } })).json()).project;
  const p2 = (await (await req(env, '/api/admin/projects', { method: 'POST', token, body: { title: 'P2', thumbnail_url: uploaded.url, published: true } })).json()).project;

  await req(env, `/api/admin/projects/${p1.id}`, { method: 'DELETE', token });
  assert.equal(env.MEDIA_BUCKET.objects.has(slot.key), true, 'shared media must not be deleted');

  await req(env, `/api/admin/projects/${p2.id}`, { method: 'DELETE', token });
  assert.equal(env.MEDIA_BUCKET.objects.has(slot.key), false, 'orphan media should be deleted after last reference is removed');
});

test('presigned R2 upload confirm endpoint rejects spoofed objects and accepts valid AVIF', async () => {
  const env = await createTestEnv({
    R2_ACCOUNT_ID: 'acct123',
    R2_ACCESS_KEY_ID: 'key123',
    R2_SECRET_ACCESS_KEY: 'secret123',
    R2_BUCKET_NAME: 'viraj-portfolio-media-staging',
  });
  const { token } = await (await req(env, '/api/auth/login', { method: 'POST', body: { email: OWNER_EMAIL, password: OWNER_PASSWORD } })).json();

  // Request presigned slot for AVIF
  const slot = await (await req(env, '/api/admin/media/upload-url', { method: 'POST', token, body: { content_type: 'image/avif', size: VALID_AVIF.length } })).json();
  assert.equal(slot.mode, 'presigned');
  assert.equal(slot.requires_confirm, true);

  // Simulate direct browser PUT of a spoofed HTML file to R2 -> confirm rejects & deletes
  await env.MEDIA_BUCKET.put(slot.key, SPOOFED_HTML, { httpMetadata: { contentType: 'image/avif' } });
  const badConfirm = await req(env, '/api/admin/media/confirm', { method: 'POST', token, body: { key: slot.key } });
  assert.equal(badConfirm.status, 400);
  assert.equal(env.MEDIA_BUCKET.objects.has(slot.key), false);

  // Valid AVIF upload & confirm succeeds
  const slot2 = await (await req(env, '/api/admin/media/upload-url', { method: 'POST', token, body: { content_type: 'image/avif', size: VALID_AVIF.length } })).json();
  await env.MEDIA_BUCKET.put(slot2.key, VALID_AVIF, { httpMetadata: { contentType: 'image/avif' } });
  const okConfirm = await req(env, '/api/admin/media/confirm', { method: 'POST', token, body: { key: slot2.key } });
  assert.equal(okConfirm.status, 200);
  assert.equal((await okConfirm.json()).is_image, true);
});

test('D1-only mode stores/serves images, rejects videos and >1MB images, and cleans up orphans', async () => {
  const env = await createTestEnv({ MEDIA_BUCKET: undefined, MAX_UPLOAD_BYTES: String(1024 * 1024) });
  const { token } = await (await req(env, '/api/auth/login', { method: 'POST', body: { email: OWNER_EMAIL, password: OWNER_PASSWORD } })).json();

  // Reject video upload and oversized image in D1-only mode
  assert.equal((await req(env, '/api/admin/media/upload-url', { method: 'POST', token, body: { content_type: 'video/mp4', size: 1024 } })).status, 400);
  assert.equal((await req(env, '/api/admin/media/upload-url', { method: 'POST', token, body: { content_type: 'image/png', size: 2 * 1024 * 1024 } })).status, 400);

  // Upload valid PNG into D1 media_blobs
  const slot = await (await req(env, '/api/admin/media/upload-url', { method: 'POST', token, body: { content_type: 'image/png', size: VALID_PNG.length } })).json();
  assert.equal(slot.mode, 'direct');
  const uploadRes = await req(env, new URL(slot.upload_url).pathname, { method: 'PUT', body: VALID_PNG });
  assert.equal(uploadRes.status, 200);
  assert.equal(env.DB._tables.media_blobs.has(slot.key), true);

  // Serve full and byte-range responses (simulating D1 array-encoded BLOB)
  const full = await req(env, `/media/${slot.key}`);
  assert.equal(full.status, 200);
  assert.equal(full.headers.get('Content-Type'), 'image/png');
  assert.deepEqual(new Uint8Array(await full.arrayBuffer()), VALID_PNG);

  const range = await req(env, `/media/${slot.key}`, { headers: { Range: 'bytes=0-7' } });
  assert.equal(range.status, 206);
  assert.equal((await range.arrayBuffer()).byteLength, 8);

  // Orphan cleanup removes blob from D1
  const p = (await (await req(env, '/api/admin/projects', { method: 'POST', token, body: { title: 'D1 Img', thumbnail_url: slot.public_url, published: true } })).json()).project;
  await req(env, `/api/admin/projects/${p.id}`, { method: 'DELETE', token });
  assert.equal(env.DB._tables.media_blobs.has(slot.key), false);
});
