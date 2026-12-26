import { describe, expect, it } from 'vitest';
import { checkAdminAuth, generateManageToken, sha256Hex } from '../src/worker/security.ts';

describe('worker security primitives', () => {
  it('generates prefixed manage tokens and deterministic SHA-256 hashes', async () => {
    const t1 = generateManageToken();
    const t2 = generateManageToken();
    expect(t1.startsWith('aesh_')).toBe(true);
    expect(t1).not.toBe(t2);
    expect(await sha256Hex(t1)).toBe(await sha256Hex(t1));
    expect((await sha256Hex(t1)).length).toBe(64);
  });

  it('enforces fail-closed admin authentication on non-localhost origins', () => {
    const prodReq = new Request('https://ae.example.com/api/admin/scripts');
    // Fail-closed even if ALLOW_LOCAL_ADMIN is true
    expect(checkAdminAuth(prodReq, { ALLOW_LOCAL_ADMIN: 'true' }).ok).toBe(false);

    // Accepts Cloudflare Access email header
    const cfAccessReq = new Request('https://ae.example.com/api/admin/scripts', {
      headers: { 'Cf-Access-Authenticated-User-Email': 'owner@example.com' },
    });
    const cfRes = checkAdminAuth(cfAccessReq, {});
    expect(cfRes.ok).toBe(true);
    expect(cfRes.method).toBe('cloudflare-access');

    // Accepts matching X-Admin-Key
    const secretReq = new Request('https://ae.example.com/api/admin/scripts', {
      headers: { 'X-Admin-Key': 'super-secret' },
    });
    expect(checkAdminAuth(secretReq, { ADMIN_SECRET: 'super-secret' }).ok).toBe(true);
    expect(checkAdminAuth(secretReq, { ADMIN_SECRET: 'other-secret' }).ok).toBe(false);

    // Allows localhost dev when ALLOW_LOCAL_ADMIN is true and ADMIN_SECRET is unset
    const localReq = new Request('http://localhost:5173/api/admin/scripts');
    expect(checkAdminAuth(localReq, { ALLOW_LOCAL_ADMIN: 'true' }).method).toBe('local-dev');
  });
});
