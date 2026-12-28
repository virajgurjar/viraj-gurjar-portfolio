/**
 * Dependency-free AWS Signature Version 4 (SigV4) presigned PUT URL generator
 * for Cloudflare R2 S3-compatible object storage.
 *
 * Uses only Web Crypto APIs so it runs natively inside Cloudflare Workers and Node 20+.
 */

import { toHex } from './security.js';

const textEncoder = new TextEncoder();

function encodeRfc3986(value) {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

async function hmacRaw(key, message) {
  const keyBytes = typeof key === 'string' ? textEncoder.encode(key) : key;
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, textEncoder.encode(message)));
}

async function sha256Hex(message) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(message));
  return toHex(new Uint8Array(digest));
}

function formatAmzDate(date) {
  const iso = date.toISOString().replace(/[:-]|\.\d{3}/g, '');
  return { amzDate: iso, dateStamp: iso.slice(0, 8) };
}

/**
 * Generate a short-lived presigned PUT URL for uploading directly to Cloudflare R2.
 */
export async function createR2PresignedPutUrl({
  accountId,
  accessKeyId,
  secretAccessKey,
  bucketName,
  objectKey,
  contentType,
  expiresInSeconds = 300,
  now = new Date(),
}) {
  if (!accountId || !accessKeyId || !secretAccessKey || !bucketName || !objectKey) {
    throw new Error('Missing required R2 presign configuration.');
  }
  const region = 'auto';
  const service = 's3';
  const host = `${accountId}.r2.cloudflarestorage.com`;
  const canonicalUri = `/${encodeRfc3986(bucketName)}/${objectKey.split('/').map(encodeRfc3986).join('/')}`;
  const { amzDate, dateStamp } = formatAmzDate(now);
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const expires = Math.max(60, Math.min(3600, Math.floor(expiresInSeconds)));

  const queryParams = new Map([
    ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
    ['X-Amz-Credential', `${accessKeyId}/${credentialScope}`],
    ['X-Amz-Date', amzDate],
    ['X-Amz-Expires', String(expires)],
    ['X-Amz-SignedHeaders', contentType ? 'content-type;host' : 'host'],
  ]);

  const canonicalQuery = Array.from(queryParams.entries())
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`)
    .join('&');

  const canonicalHeaders = contentType
    ? `content-type:${contentType}\nhost:${host}\n`
    : `host:${host}\n`;
  const signedHeaders = contentType ? 'content-type;host' : 'host';

  const canonicalRequest = [
    'PUT',
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    'UNSIGNED-PAYLOAD',
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = await hmacRaw(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = await hmacRaw(kDate, region);
  const kService = await hmacRaw(kRegion, service);
  const kSigning = await hmacRaw(kService, 'aws4_request');
  const signature = toHex(await hmacRaw(kSigning, stringToSign));

  return {
    uploadUrl: `https://${host}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`,
    headers: contentType ? { 'Content-Type': contentType } : {},
    expiresAt: new Date(now.getTime() + expires * 1000).toISOString(),
  };
}
