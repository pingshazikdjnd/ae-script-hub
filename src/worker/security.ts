/**
 * Edge security primitives for AE Script Hub:
 * - Privacy-preserving SHA-256 IP hashing + D1 fixed-window epoch-bucket rate limiter
 * - Cloudflare Turnstile server-side verification
 * - Author Manage Token generation & SHA-256 verification
 * - Fail-closed Admin authentication (Cloudflare Access / ADMIN_SECRET / localhost-only dev)
 */

export async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function generateManageToken(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `aesh_${hex}`;
}

/**
 * Extract caller IP for rate limiting and Turnstile remoteip.
 * `cf-connecting-ip` is authoritative on Cloudflare Edge; `x-forwarded-for` is only a local/dev fallback.
 */
export function getClientIp(req: Request): string {
  return (
    req.headers.get('cf-connecting-ip') ||
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    '127.0.0.1'
  );
}

/**
 * D1-backed fixed-window epoch-bucket rate limiter (`Math.floor(nowSec / windowSec) * windowSec`).
 */
export async function checkRateLimit(
  db: D1Database,
  ip: string,
  action: string,
  limit: number,
  windowSec: number,
): Promise<{ allowed: boolean; remaining: number; retryAfterSec: number }> {
  const nowSec = Math.floor(Date.now() / 1000);
  const windowStart = Math.floor(nowSec / windowSec) * windowSec;
  const expiresAt = windowStart + windowSec;
  const retryAfterSec = Math.max(1, expiresAt - nowSec);
  const ipHash = await sha256Hex(`${ip}::aesh-rl`);

  // Prune expired buckets cleanly without deleting longer-window active records
  await db
    .prepare(
      `DELETE FROM rate_limits
       WHERE (expires_at > 0 AND expires_at < ?)
          OR (expires_at = 0 AND window_start < ?)`,
    )
    .bind(nowSec, nowSec - 7200)
    .run();

  const row = await db
    .prepare(
      `INSERT INTO rate_limits (ip_hash, action, window_start, count, expires_at)
       VALUES (?, ?, ?, 1, ?)
       ON CONFLICT(ip_hash, action, window_start)
       DO UPDATE SET count = count + 1, expires_at = excluded.expires_at
       RETURNING count`,
    )
    .bind(ipHash, action, windowStart, expiresAt)
    .first<{ count: number }>();

  const count = Number(row?.count ?? 1);
  if (count > limit) {
    return { allowed: false, remaining: 0, retryAfterSec };
  }

  return {
    allowed: true,
    remaining: Math.max(0, limit - count),
    retryAfterSec,
  };
}

export interface VerifyTurnstileOptions {
  siteKey?: string;
  expectedHostname?: string;
  allowedHostnames?: string[];
}

export function resolveExpectedTurnstileHostnames(
  reqUrl: string,
  allowedList?: string,
): { expectedHostname?: string; allowedHostnames: string[] } {
  let expectedHostname: string | undefined;
  try {
    const host = new URL(reqUrl).hostname.trim().toLowerCase();
    if (host) expectedHostname = host;
  } catch {
    // Ignore malformed URL
  }
  const allowed = new Set<string>();
  if (expectedHostname) allowed.add(expectedHostname);
  if (allowedList) {
    for (const raw of allowedList.split(',')) {
      const host = raw.trim().toLowerCase();
      if (host) allowed.add(host);
    }
  }
  return {
    expectedHostname,
    allowedHostnames: Array.from(allowed),
  };
}

export async function verifyTurnstileToken(
  secretKey: string | undefined,
  token: string | undefined,
  ip: string,
  opts?: VerifyTurnstileOptions,
): Promise<{ ok: boolean; error?: string }> {
  if (!secretKey || !secretKey.trim()) {
    if (opts?.siteKey?.trim()) {
      // Fail closed when Turnstile site key is configured without matching server secret
      return { ok: false, error: '服务端缺少 TURNSTILE_SECRET_KEY 配置，已拒绝提交。' };
    }
    // Turnstile not configured (e.g., local dev) -> bypass cleanly
    return { ok: true };
  }
  if (!token || !token.trim()) {
    return { ok: false, error: '请先完成 Cloudflare Turnstile 人机验证后再提交。' };
  }

  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    const form = new URLSearchParams();
    form.set('secret', secretKey.trim());
    form.set('response', token.trim());
    if (ip && ip !== '127.0.0.1') {
      form.set('remoteip', ip);
    }

    let signal: AbortSignal | undefined;
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
      signal = AbortSignal.timeout(5000);
    } else if (typeof AbortController !== 'undefined') {
      const controller = new AbortController();
      signal = controller.signal;
      timer = setTimeout(() => controller.abort(), 5000);
    }

    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: form,
      ...(signal ? { signal } : {}),
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, error: '人机验证服务响应异常，请稍后重试。' };
    }
    const data = (await res.json()) as {
      success?: boolean;
      hostname?: string;
      'error-codes'?: string[];
    };
    if (!data.success) {
      return {
        ok: false,
        error: `人机验证未通过 (${(data['error-codes'] ?? ['invalid-token']).join(', ')})，请刷新重试。`,
      };
    }

    const expectedHost = opts?.expectedHostname?.trim().toLowerCase();
    const allowedHosts = new Set<string>();
    if (expectedHost) allowedHosts.add(expectedHost);
    for (const rawHost of opts?.allowedHostnames ?? []) {
      const h = rawHost.trim().toLowerCase();
      if (h) allowedHosts.add(h);
    }
    const returnedHost = typeof data.hostname === 'string' ? data.hostname.trim().toLowerCase() : '';
    const isLocalExpected =
      expectedHost === 'localhost' ||
      expectedHost === '127.0.0.1' ||
      expectedHost === '::1' ||
      expectedHost === '[::1]';
    if (
      allowedHosts.size > 0 &&
      !isLocalExpected &&
      returnedHost &&
      returnedHost !== 'example.com' &&
      !allowedHosts.has(returnedHost)
    ) {
      return {
        ok: false,
        error: '人机验证来源域名不匹配，请刷新页面后重试。',
      };
    }

    return { ok: true };
  } catch {
    return { ok: false, error: '无法连接 Cloudflare Turnstile 校验服务，请稍后重试。' };
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(a)),
    crypto.subtle.digest('SHA-256', encoder.encode(b)),
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);
  const subtleWithTiming = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (a: BufferSource, b: BufferSource) => boolean;
  };
  if (typeof subtleWithTiming.timingSafeEqual === 'function') {
    return subtleWithTiming.timingSafeEqual(bytesA, bytesB);
  }
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

const JWKS_CACHE_TTL_MS = 10 * 60 * 1000;
const JWKS_ROTATION_REFETCH_COOLDOWN_MS = 30 * 1000;
const jwksCache = new Map<string, { keys: JsonWebKey[]; fetchedAt: number }>();

export function clearJwksCacheForTest(): void {
  jwksCache.clear();
}

function normalizeTeamDomain(raw: string): string | null {
  const trimmed = raw.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '').toLowerCase();
  if (!trimmed || /[\s/@?#]/.test(trimmed)) return null;
  return trimmed;
}

function decodeBase64Url(segment: string): Uint8Array | null {
  if (!segment || !/^[A-Za-z0-9_-]+$/.test(segment)) return null;
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (segment.length % 4)) % 4);
  try {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

async function fetchCloudflareAccessJwks(
  teamDomain: string,
  requiredKid: string | undefined,
  fetchFn: typeof fetch,
): Promise<JsonWebKey[]> {
  const nowMs = Date.now();
  const cached = jwksCache.get(teamDomain);
  if (cached && nowMs - cached.fetchedAt < JWKS_CACHE_TTL_MS) {
    const hasKid = !requiredKid || cached.keys.some((k) => (k as { kid?: string }).kid === requiredKid);
    if (hasKid || nowMs - cached.fetchedAt < JWKS_ROTATION_REFETCH_COOLDOWN_MS) {
      return cached.keys;
    }
  }

  let timer: ReturnType<typeof setTimeout> | null = null;
  let signal: AbortSignal | undefined;
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    signal = AbortSignal.timeout(5000);
  } else if (typeof AbortController !== 'undefined') {
    const controller = new AbortController();
    signal = controller.signal;
    timer = setTimeout(() => controller.abort(), 5000);
  }

  let data: { keys?: unknown };
  try {
    const res = await fetchFn(`https://${teamDomain}/cdn-cgi/access/certs`, {
      headers: { Accept: 'application/json' },
      ...(signal ? { signal } : {}),
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`JWKS fetch failed (${res.status})`);
    }
    data = (await res.json()) as { keys?: unknown };
  } finally {
    if (timer !== null) clearTimeout(timer);
  }

  const keys = Array.isArray(data?.keys)
    ? (data.keys.filter((k): k is JsonWebKey => Boolean(k && typeof k === 'object')) as JsonWebKey[])
    : [];
  if (keys.length > 0) {
    jwksCache.set(teamDomain, { keys, fetchedAt: nowMs });
  }
  return keys;
}

export interface AccessJwtVerifyOptions {
  teamDomain: string;
  aud: string;
  nowSec?: number;
  jwks?: { keys: JsonWebKey[] };
  fetchFn?: typeof fetch;
}

export async function verifyCloudflareAccessJwt(
  token: string,
  opts: AccessJwtVerifyOptions,
): Promise<{ ok: boolean; email?: string; sub?: string }> {
  const teamDomain = normalizeTeamDomain(opts.teamDomain);
  const expectedAud = opts.aud.trim();
  if (!teamDomain || !expectedAud || !token) return { ok: false };

  const parts = token.trim().split('.');
  if (parts.length !== 3) return { ok: false };
  const [headerB64, payloadB64, sigB64] = parts;

  const headerBytes = decodeBase64Url(headerB64);
  const payloadBytes = decodeBase64Url(payloadB64);
  const sigBytes = decodeBase64Url(sigB64);
  if (!headerBytes || !payloadBytes || !sigBytes) return { ok: false };

  let header: { alg?: unknown; kid?: unknown };
  let payload: { aud?: unknown; iss?: unknown; exp?: unknown; nbf?: unknown; email?: unknown; sub?: unknown };
  try {
    const decoder = new TextDecoder();
    header = JSON.parse(decoder.decode(headerBytes)) as typeof header;
    payload = JSON.parse(decoder.decode(payloadBytes)) as typeof payload;
  } catch {
    return { ok: false };
  }

  if (!header || typeof header !== 'object' || header.alg !== 'RS256') return { ok: false };
  if (!payload || typeof payload !== 'object') return { ok: false };

  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || nowSec >= payload.exp) {
    return { ok: false };
  }
  if (
    payload.nbf !== undefined &&
    (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || nowSec < payload.nbf)
  ) {
    return { ok: false };
  }

  const expectedIss = `https://${teamDomain}`;
  if (payload.iss !== expectedIss) {
    return { ok: false };
  }

  const audMatches = Array.isArray(payload.aud)
    ? payload.aud.includes(expectedAud)
    : payload.aud === expectedAud;
  if (!audMatches) {
    return { ok: false };
  }

  const kid = typeof header.kid === 'string' && header.kid.trim() ? header.kid.trim() : undefined;
  let keys: JsonWebKey[];
  try {
    keys = opts.jwks
      ? opts.jwks.keys
      : await fetchCloudflareAccessJwks(teamDomain, kid, opts.fetchFn ?? fetch);
  } catch {
    return { ok: false };
  }

  const candidates = keys.filter((k) => {
    const rec = k as JsonWebKey & { kid?: string; alg?: string; use?: string };
    if (rec.kty !== 'RSA') return false;
    if (rec.use && rec.use !== 'sig') return false;
    if (rec.alg && rec.alg !== 'RS256') return false;
    if (kid && rec.kid !== kid) return false;
    return true;
  });

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  for (const jwk of candidates) {
    try {
      const key = await crypto.subtle.importKey(
        'jwk',
        jwk,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify'],
      );
      const valid = await crypto.subtle.verify(
        'RSASSA-PKCS1-v1_5',
        key,
        sigBytes,
        signingInput,
      );
      if (valid) {
        return {
          ok: true,
          email: typeof payload.email === 'string' ? payload.email : undefined,
          sub: typeof payload.sub === 'string' ? payload.sub : undefined,
        };
      }
    } catch {
      // Try next candidate JWK
    }
  }

  return { ok: false };
}

export interface AdminAuthResult {
  ok: boolean;
  actor?: string;
  method?: 'cloudflare-access' | 'admin-secret' | 'local-dev';
}

export async function checkAdminAuth(
  req: Request,
  env: {
    ADMIN_SECRET?: string;
    ALLOW_LOCAL_ADMIN?: string;
    CF_ACCESS_TEAM_DOMAIN?: string;
    CF_ACCESS_AUD?: string;
  },
): Promise<AdminAuthResult> {
  // 1. Cloudflare Access Zero Trust JWT verification (only when team domain & AUD are configured)
  const teamDomain = env.CF_ACCESS_TEAM_DOMAIN?.trim();
  const aud = env.CF_ACCESS_AUD?.trim();
  const cfJwt = req.headers.get('cf-access-jwt-assertion')?.trim();
  if (teamDomain && aud && cfJwt) {
    const verified = await verifyCloudflareAccessJwt(cfJwt, { teamDomain, aud });
    if (verified.ok) {
      return {
        ok: true,
        actor: verified.email || verified.sub || 'Cloudflare Access',
        method: 'cloudflare-access',
      };
    }
  }

  // 2. Shared secret header (X-Admin-Key) with constant-time comparison
  const providedKey = req.headers.get('x-admin-key')?.trim();
  const expectedSecret = env.ADMIN_SECRET?.trim();
  if (expectedSecret && providedKey && (await constantTimeEqual(providedKey, expectedSecret))) {
    return { ok: true, actor: 'Admin Key', method: 'admin-secret' };
  }

  // 3. Localhost-only dev convenience (fail-closed on any non-localhost domain!)
  try {
    const host = new URL(req.url).hostname;
    const isLocalhost = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
    if (isLocalhost && env.ALLOW_LOCAL_ADMIN === 'true' && !expectedSecret && !teamDomain && !aud) {
      return { ok: true, actor: 'localhost-dev', method: 'local-dev' };
    }
  } catch {
    // Ignore malformed URL
  }

  return { ok: false };
}

export class PayloadTooLargeError extends Error {
  constructor(message = '请求体超过允许上限') {
    super(message);
    this.name = 'PayloadTooLargeError';
  }
}

export class InvalidContentLengthError extends Error {
  constructor(message = 'Content-Length 请求头格式不合法') {
    super(message);
    this.name = 'InvalidContentLengthError';
  }
}

export function validateContentLengthHeader(req: Request, maxBytes: number): void {
  const rawLen = req.headers.get('content-length');
  if (rawLen === null) return;
  const trimmed = rawLen.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new InvalidContentLengthError('Content-Length 请求头格式不合法');
  }
  const len = Number(trimmed);
  if (!Number.isSafeInteger(len) || len < 0) {
    throw new InvalidContentLengthError('Content-Length 请求头格式不合法');
  }
  if (len > maxBytes) {
    throw new PayloadTooLargeError(`请求体超过 ${maxBytes} 字节上限`);
  }
}

export async function readBytesWithLimit(req: Request, maxBytes: number): Promise<Uint8Array> {
  validateContentLengthHeader(req, maxBytes);
  const body = req.body;
  if (!body) return new Uint8Array(0);

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.byteLength > 0) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new PayloadTooLargeError(`请求体超过 ${maxBytes} 字节上限`);
      }
      chunks.push(value);
    }
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function readJsonWithLimit(req: Request, maxBytes: number): Promise<unknown> {
  const bytes = await readBytesWithLimit(req, maxBytes);
  if (bytes.byteLength === 0) return null;
  try {
    return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
  } catch {
    return null;
  }
}

export async function readMultipartFormDataWithLimit(
  req: Request,
  maxBytes: number,
): Promise<FormData> {
  validateContentLengthHeader(req, maxBytes);
  const body = req.body;
  if (!body) {
    return req.formData();
  }

  const reader = body.getReader();
  let totalBytes = 0;
  let overflowed = false;

  const boundedStream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            controller.close();
            return;
          }
          if (value && value.byteLength > 0) {
            totalBytes += value.byteLength;
            if (totalBytes > maxBytes) {
              overflowed = true;
              await reader.cancel().catch(() => {});
              controller.error(new PayloadTooLargeError(`请求体超过 ${maxBytes} 字节上限`));
              return;
            }
            controller.enqueue(value);
            return;
          }
        }
      } catch (err) {
        controller.error(err);
      }
    },
    cancel(reason) {
      return reader.cancel(reason).catch(() => {});
    },
  });

  const headers = new Headers();
  const contentType = req.headers.get('content-type');
  if (contentType) headers.set('content-type', contentType);

  const boundedReq = new Request(req.url, {
    method: req.method,
    headers,
    body: boundedStream,
    duplex: 'half',
  } as RequestInit);

  try {
    return await boundedReq.formData();
  } catch (err) {
    if (overflowed || err instanceof PayloadTooLargeError) {
      throw new PayloadTooLargeError(`请求体超过 ${maxBytes} 字节上限`);
    }
    throw err;
  }
}
