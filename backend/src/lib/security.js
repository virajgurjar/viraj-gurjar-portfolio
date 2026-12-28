/**
 * Security, crypto, CORS, validation, and media-signature helpers.
 * Uses only Web Crypto / standard Web APIs (compatible with Cloudflare Workers and Node 20+).
 */

export const PBKDF2_ITERATIONS = 100_000;
export const DEFAULT_MAX_UPLOAD_BYTES = 100 * 1024 * 1024; // 100 MB
export const MAX_JSON_BODY_BYTES = 256 * 1024; // 256 KB
export const LOGIN_MAX_FAILURES = 5;
export const LOGIN_WINDOW_MS = 15 * 60 * 1000;

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export const MEDIA_KEY_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.(jpg|png|webp|avif|mp4|webm)$/i;
export const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const ALLOWED_CATEGORIES = new Set(['featured', 'reel', 'youtube', 'client']);

export const ALLOWED_MEDIA_TYPES = Object.freeze({
  'image/jpeg': { extension: 'jpg', isImage: true },
  'image/png': { extension: 'png', isImage: true },
  'image/webp': { extension: 'webp', isImage: true },
  'image/avif': { extension: 'avif', isImage: true },
  'video/mp4': { extension: 'mp4', isImage: false },
  'video/webm': { extension: 'webm', isImage: false },
});

const MP4_BRANDS = new Set([
  'isom', 'iso2', 'iso3', 'iso4', 'iso5', 'iso6', 'iso7', 'iso8',
  'avc1', 'mp41', 'mp42', 'mp71', 'm4v ', 'm4a ', 'qt  ', 'dash', 'msnv', 'f4v ',
]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function toBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64Url(value) {
  const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256Hex(input) {
  const data = typeof input === 'string' ? textEncoder.encode(input) : input;
  const digest = await crypto.subtle.digest('SHA-256', data);
  return toHex(new Uint8Array(digest));
}

export function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function timingSafeEqualStrings(a, b) {
  const ab = textEncoder.encode(String(a));
  const bb = textEncoder.encode(String(b));
  if (ab.length !== bb.length) return false;
  return timingSafeEqualBytes(ab, bb);
}

export function randomToken(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

/**
 * Hash a password using PBKDF2-SHA256 (compatible with Cloudflare Workers Web Crypto).
 * Output format: pbkdf2$sha256$<iterations>$<salt_b64url>$<hash_b64url>
 */
export async function hashPassword(password, iterations = PBKDF2_ITERATIONS) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(String(password)),
    { name: 'PBKDF2' },
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    key,
    256,
  );
  return `pbkdf2$sha256$${iterations}$${toBase64Url(salt)}$${toBase64Url(new Uint8Array(bits))}`;
}

export async function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 5 || parts[0] !== 'pbkdf2' || parts[1] !== 'sha256') return false;
  const iterations = Number(parts[2]);
  if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > 100_000) return false;
  let salt;
  let expected;
  try {
    salt = fromBase64Url(parts[3]);
    expected = fromBase64Url(parts[4]);
  } catch {
    return false;
  }
  if (salt.length < 8 || expected.length !== 32) return false;
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    key,
    256,
  );
  return timingSafeEqualBytes(new Uint8Array(bits), expected);
}

// Fixed dummy hash used when the email doesn't match OWNER_EMAIL to equalize timing.
export const DUMMY_PASSWORD_HASH =
  'pbkdf2$sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

export async function hmacSign(secret, payload) {
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', key, textEncoder.encode(payload));
  return toBase64Url(new Uint8Array(signature));
}

export async function createSignedUploadToken(secret, claims) {
  const payload = toBase64Url(textEncoder.encode(JSON.stringify(claims)));
  const sig = await hmacSign(secret, payload);
  return `${payload}.${sig}`;
}

export async function verifySignedUploadToken(secret, token) {
  if (!secret || typeof token !== 'string') return null;
  const dot = token.indexOf('.');
  if (dot <= 0 || token.indexOf('.', dot + 1) !== -1) return null;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = await hmacSign(secret, payload);
  if (!timingSafeEqualStrings(sig, expected)) return null;
  try {
    const claims = JSON.parse(textDecoder.decode(fromBase64Url(payload)));
    if (!claims || typeof claims.exp !== 'number' || Date.now() > claims.exp) return null;
    if (!MEDIA_KEY_RE.test(String(claims.key || ''))) return null;
    if (!ALLOWED_MEDIA_TYPES[claims.contentType]) return null;
    return claims;
  } catch {
    return null;
  }
}

export function parseAllowedOrigins(env) {
  return String(env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((origin) => origin.trim().replace(/\/+$/, ''))
    .filter(Boolean);
}

export function resolveCorsOrigin(request, env) {
  const origin = request.headers.get('Origin');
  if (!origin) return '';
  const allowed = parseAllowedOrigins(env);
  const normalized = origin.trim().replace(/\/+$/, '');
  return allowed.includes(normalized) ? normalized : '';
}

export function buildSecurityHeaders(corsOrigin, { isPrivate = false } = {}) {
  const headers = new Headers({
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'X-Frame-Options': 'DENY',
    Vary: 'Origin',
  });
  if (isPrivate) headers.set('Cache-Control', 'no-store');
  if (corsOrigin) {
    headers.set('Access-Control-Allow-Origin', corsOrigin);
    headers.set('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    headers.set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    headers.set('Access-Control-Max-Age', '600');
  }
  return headers;
}

export function normalizeHttpsUrl(value, { allowEmpty = true, label = 'URL' } = {}) {
  if (value === null || value === undefined || value === '') {
    return allowEmpty ? null : { error: `${label} is required.` };
  }
  if (typeof value !== 'string') return { error: `${label} must be a string.` };
  const trimmed = value.trim();
  if (!trimmed) return allowEmpty ? null : { error: `${label} is required.` };
  if (trimmed.length > 2048) return { error: `${label} is too long.` };
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { error: `${label} must be a valid HTTPS URL.` };
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    return { error: `${label} must be a secure HTTPS URL.` };
  }
  return parsed.href;
}

/**
 * Validate a project create/update payload.
 * Returns { data } on success or { error } on validation failure.
 */
export function validateProjectPayload(body, { partial = false } = {}) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { error: 'Invalid project payload.' };
  }
  const out = {};

  if (!partial || 'title' in body) {
    const title = typeof body.title === 'string' ? body.title.trim() : '';
    if (!title || title.length > 120) {
      return { error: 'Title must be between 1 and 120 characters.' };
    }
    out.title = title;
  }

  if (!partial || 'description' in body) {
    const description = body.description == null ? '' : String(body.description).trim();
    if (description.length > 800) {
      return { error: 'Description must be 800 characters or fewer.' };
    }
    out.description = description;
  }

  if (!partial || 'category' in body) {
    const category = body.category == null ? 'featured' : String(body.category).trim();
    if (!ALLOWED_CATEGORIES.has(category)) {
      return { error: 'Category must be featured, reel, youtube, or client.' };
    }
    out.category = category;
  }

  if (!partial || 'sort_order' in body) {
    const sortOrder = body.sort_order == null || body.sort_order === '' ? 0 : Number(body.sort_order);
    if (!Number.isSafeInteger(sortOrder)) {
      return { error: 'Sort order must be an integer.' };
    }
    out.sort_order = sortOrder;
  }

  if (!partial || 'published' in body) {
    out.published = Boolean(body.published) ? 1 : 0;
  }

  for (const [field, label] of [
    ['video_url', 'Video link'],
    ['thumbnail_url', 'Thumbnail URL'],
    ['external_url', 'Original project link'],
  ]) {
    if (!partial || field in body) {
      const normalized = normalizeHttpsUrl(body[field], { allowEmpty: true, label });
      if (normalized && typeof normalized === 'object' && normalized.error) return normalized;
      out[field] = normalized;
    }
  }

  return { data: out };
}

function cleanStringList(input, { maxItems, maxLength, label }) {
  if (input === undefined || input === null) return [];
  if (!Array.isArray(input)) return { error: `${label} must be an array.` };
  if (input.length > maxItems) return { error: `${label} allows at most ${maxItems} items.` };
  const result = [];
  for (const item of input) {
    const value = String(item ?? '').trim();
    if (!value) continue;
    if (value.length > maxLength) return { error: `Each item in ${label} must be ${maxLength} characters or fewer.` };
    result.push(value);
  }
  return result;
}

function cleanObjectList(input, fields, { maxItems, maxFieldLength, label }) {
  if (input === undefined || input === null) return [];
  if (!Array.isArray(input)) return { error: `${label} must be an array.` };
  if (input.length > maxItems) return { error: `${label} allows at most ${maxItems} items.` };
  const result = [];
  for (const item of input) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { error: `Invalid item in ${label}.` };
    }
    const clean = {};
    let hasContent = false;
    for (const field of fields) {
      const value = String(item[field] ?? '').trim();
      if (value.length > maxFieldLength) {
        return { error: `${label}.${field} must be ${maxFieldLength} characters or fewer.` };
      }
      clean[field] = value;
      if (value) hasContent = true;
    }
    if (hasContent) result.push(clean);
  }
  return result;
}

export function validateSettingsPayload(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { error: 'Invalid settings payload.' };
  }
  const about = String(body.about ?? '').trim();
  if (!about || about.length > 1200) {
    return { error: 'About text must be between 1 and 1200 characters.' };
  }
  const email = String(body.email ?? '').trim();
  if (email && (email.length > 254 || !EMAIL_RE.test(email))) {
    return { error: 'Contact email must be a valid email address.' };
  }
  const phone = String(body.phone ?? '').trim();
  if (phone.length > 40) return { error: 'Phone number must be 40 characters or fewer.' };
  const location = String(body.location ?? '').trim();
  if (location.length > 80) return { error: 'Location must be 80 characters or fewer.' };

  const urls = {};
  for (const [field, label] of [
    ['profile_image_url', 'Profile image URL'],
    ['showreel', 'Showreel URL'],
    ['instagram', 'Instagram URL'],
    ['youtube', 'YouTube URL'],
    ['linkedin', 'LinkedIn URL'],
  ]) {
    const normalized = normalizeHttpsUrl(body[field], { allowEmpty: true, label });
    if (normalized && typeof normalized === 'object' && normalized.error) return normalized;
    urls[field] = normalized || '';
  }

  const skills = cleanStringList(body.skills, { maxItems: 50, maxLength: 120, label: 'skills' });
  if (skills.error) return skills;
  const tools = cleanStringList(body.tools, { maxItems: 50, maxLength: 80, label: 'tools' });
  if (tools.error) return tools;
  const languages = cleanStringList(body.languages, { maxItems: 20, maxLength: 60, label: 'languages' });
  if (languages.error) return languages;
  const education = cleanObjectList(body.education, ['year', 'qualification', 'institution'], {
    maxItems: 30, maxFieldLength: 240, label: 'education',
  });
  if (education.error) return education;
  const experience = cleanObjectList(body.experience, ['period', 'role', 'company', 'details'], {
    maxItems: 30, maxFieldLength: 600, label: 'experience',
  });
  if (experience.error) return experience;

  return {
    data: {
      about,
      profile_image_url: urls.profile_image_url,
      skills,
      tools,
      education,
      experience,
      languages,
      email,
      phone,
      showreel: urls.showreel,
      instagram: urls.instagram,
      youtube: urls.youtube,
      linkedin: urls.linkedin,
      location,
    },
  };
}

/**
 * Inspect leading file bytes to verify supported media signatures.
 * Checks AVIF before MP4 because both share the ISO BMFF `ftyp` box header.
 */
export function detectMediaSignature(headerBytes) {
  const bytes = headerBytes instanceof Uint8Array ? headerBytes : new Uint8Array(headerBytes);
  if (bytes.length < 4) return null;
  const starts = (...sig) => bytes.length >= sig.length && sig.every((v, i) => bytes[i] === v);
  const ascii = (start, end) =>
    bytes.length >= end ? String.fromCharCode(...bytes.slice(start, end)) : '';

  if (starts(0xff, 0xd8, 0xff)) return 'image/jpeg';
  if (starts(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return 'image/png';
  if (starts(0x52, 0x49, 0x46, 0x46) && bytes.length >= 12 && ascii(8, 12) === 'WEBP') {
    return 'image/webp';
  }
  if (starts(0x1a, 0x45, 0xdf, 0xa3)) return 'video/webm';

  if (bytes.length >= 12 && ascii(4, 8) === 'ftyp') {
    const majorBrand = ascii(8, 12).toLowerCase();
    const boxSize = Math.min(bytes.length, 32);
    const brands = ascii(8, boxSize).toLowerCase();
    if (majorBrand === 'avif' || majorBrand === 'avis' || brands.includes('avif') || brands.includes('avis')) {
      return 'image/avif';
    }
    if (MP4_BRANDS.has(majorBrand)) return 'video/mp4';
    // Check compatible brands for valid MP4 video brands
    for (let offset = 16; offset + 4 <= boxSize; offset += 4) {
      if (MP4_BRANDS.has(ascii(offset, offset + 4).toLowerCase())) return 'video/mp4';
    }
  }
  return null;
}

export function extractOwnedMediaKey(url, publicMediaBaseUrl) {
  if (!url || !publicMediaBaseUrl) return null;
  const base = String(publicMediaBaseUrl).replace(/\/+$/, '') + '/';
  if (!String(url).startsWith(base)) return null;
  const key = String(url).slice(base.length).split('?')[0].split('#')[0];
  return MEDIA_KEY_RE.test(key) ? key : null;
}
