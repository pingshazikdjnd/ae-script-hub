/**
 * Edge security primitives for AE Script Hub:
 * - Privacy-preserving SHA-256 IP hashing + D1 sliding-window rate limiter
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

export function getClientIp(req: Request): string {
  return (
    req.headers.get('cf-connecting-ip') ||
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    '127.0.0.1'
  );
}

export async function checkRateLimit(
  db: D1Database,
  ip: string,
  action: string,
  limit: number,
  windowSec: number,
): Promise<{ allowed: boolean; remaining: number; retryAfterSec: number }> {
  const nowSec = Math.floor(Date.now() / 1000);
  const windowStart = Math.floor(nowSec / windowSec) * windowSec;
  const retryAfterSec = Math.max(1, windowStart + windowSec - nowSec);
  const ipHash = await sha256Hex(`${ip}::aesh-rl`);

  // Prune old buckets opportunistically
  await db
    .prepare('DELETE FROM rate_limits WHERE window_start < ?')
    .bind(windowStart - windowSec * 2)
    .run();

  const existing = await db
    .prepare('SELECT count FROM rate_limits WHERE ip_hash = ? AND action = ? AND window_start = ?')
    .bind(ipHash, action, windowStart)
    .first<{ count: number }>();

  const current = existing?.count ?? 0;
  if (current >= limit) {
    return { allowed: false, remaining: 0, retryAfterSec };
  }

  await db
    .prepare(
      `INSERT INTO rate_limits (ip_hash, action, window_start, count)
       VALUES (?, ?, ?, 1)
       ON CONFLICT(ip_hash, action, window_start) DO UPDATE SET count = count + 1`,
    )
    .bind(ipHash, action, windowStart)
    .run();

  return {
    allowed: true,
    remaining: Math.max(0, limit - (current + 1)),
    retryAfterSec,
  };
}

export async function verifyTurnstileToken(
  secretKey: string | undefined,
  token: string | undefined,
  ip: string,
): Promise<{ ok: boolean; error?: string }> {
  if (!secretKey || !secretKey.trim()) {
    // Turnstile not configured (e.g., local dev) -> bypass cleanly
    return { ok: true };
  }
  if (!token || !token.trim()) {
    return { ok: false, error: '请先完成 Cloudflare Turnstile 人机验证后再提交。' };
  }

  try {
    const form = new URLSearchParams();
    form.set('secret', secretKey.trim());
    form.set('response', token.trim());
    if (ip && ip !== '127.0.0.1') {
      form.set('remoteip', ip);
    }

    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: form,
    });
    const data = (await res.json()) as { success?: boolean; 'error-codes'?: string[] };
    if (data.success) return { ok: true };
    return {
      ok: false,
      error: `人机验证未通过 (${(data['error-codes'] ?? ['invalid-token']).join(', ')})，请刷新重试。`,
    };
  } catch {
    return { ok: false, error: '无法连接 Cloudflare Turnstile 校验服务，请稍后重试。' };
  }
}

export interface AdminAuthResult {
  ok: boolean;
  actor?: string;
  method?: 'cloudflare-access' | 'admin-secret' | 'local-dev';
}

export function checkAdminAuth(
  req: Request,
  env: { ADMIN_SECRET?: string; ALLOW_LOCAL_ADMIN?: string },
): AdminAuthResult {
  // 1. Cloudflare Access Zero Trust header (injected & verified by CF edge)
  const cfEmail = req.headers.get('cf-access-authenticated-user-email');
  if (cfEmail && cfEmail.includes('@')) {
    return { ok: true, actor: cfEmail, method: 'cloudflare-access' };
  }

  // 2. Shared secret header (X-Admin-Key)
  const providedKey = req.headers.get('x-admin-key')?.trim();
  if (env.ADMIN_SECRET && env.ADMIN_SECRET.trim() && providedKey === env.ADMIN_SECRET.trim()) {
    return { ok: true, actor: 'Admin Key', method: 'admin-secret' };
  }

  // 3. Localhost-only dev convenience (fail-closed on any non-localhost domain!)
  try {
    const host = new URL(req.url).hostname;
    const isLocalhost = host === 'localhost' || host === '127.0.0.1' || host === '::1';
    if (isLocalhost && env.ALLOW_LOCAL_ADMIN === 'true' && !env.ADMIN_SECRET) {
      return { ok: true, actor: 'localhost-dev', method: 'local-dev' };
    }
  } catch {
    // Ignore malformed URL
  }

  return { ok: false };
}
