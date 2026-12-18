import '../../test-fixtures/isolatedDb.js';
import { afterEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { createServer, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { config } from '../../config.js';
import { NewApiAdapter } from './newApi.js';

const servers: Server[] = [];
const originalPowEnabled = config.checkinPowEnabled;
const originalPowTimeoutMs = config.checkinPowTimeoutMs;
const originalSolverUrl = config.turnstileSolverUrl;
const originalSiteKey = config.turnstileSiteKey;
const originalApiKey = config.turnstileSolverApiKey;

afterEach(async () => {
  config.checkinPowEnabled = originalPowEnabled;
  config.checkinPowTimeoutMs = originalPowTimeoutMs;
  config.turnstileSolverUrl = originalSolverUrl;
  config.turnstileSiteKey = originalSiteKey;
  config.turnstileSolverApiKey = originalApiKey;
  while (servers.length > 0) {
    const server = servers.pop()!;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

async function startServer(handler: Parameters<typeof createServer>[0]): Promise<string> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

function sendJson(res: ServerResponse, body: unknown, status = 200): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

function verifyPow(prefix: string, nonce: string, difficulty: number): boolean {
  if (!/^[0-9a-f]{8}$/.test(nonce)) return false;
  const digest = createHash('sha256').update(prefix).update(nonce).digest();
  const fullBytes = difficulty >> 3;
  for (let index = 0; index < fullBytes; index += 1) {
    if (digest[index] !== 0) return false;
  }
  const remainingBits = difficulty & 7;
  if (remainingBits === 0) return true;
  const mask = (0xff << (8 - remainingBits)) & 0xff;
  return (digest[fullBytes] & mask) === 0;
}

describe('NewApiAdapter PoW check-in', () => {
  it('solves a PoW challenge and retries check-in with exact pow query params (body success:false path)', async () => {
    const hits: string[] = [];
    let challengeAuth = '';
    let challengeUserId = '';
    let receivedChallengeId = '';
    let receivedNonce = '';
    let nonceValid = false;
    const prefix = 'runanytime-pow';
    const baseUrl = await startServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      hits.push(`${req.method} ${req.url}`);
      if (url.pathname === '/api/user/checkin' && req.method === 'POST') {
        const challengeId = url.searchParams.get('pow_challenge');
        const nonce = url.searchParams.get('pow_nonce');
        if (!challengeId || !nonce) {
          sendJson(res, { success: false, message: 'PoW challenge and nonce are required' });
          return;
        }
        receivedChallengeId = challengeId;
        receivedNonce = nonce;
        nonceValid = verifyPow(prefix, nonce, 8);
        sendJson(res, { success: true, message: '签到成功', data: { quota_awarded: 12500000 } });
        return;
      }
      if (url.pathname === '/api/user/pow/challenge' && req.method === 'GET') {
        challengeAuth = String(req.headers.authorization || '');
        challengeUserId = String(req.headers['new-api-user'] || '');
        if (url.searchParams.get('action') !== 'checkin') {
          sendJson(res, { success: false, message: 'missing action' }, 400);
          return;
        }
        sendJson(res, {
          success: true,
          data: {
            challenge_id: 'chal-1',
            prefix,
            difficulty: 8,
            expires_at: Math.floor(Date.now() / 1000) + 10,
          },
        });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result).toEqual({ success: true, message: '签到成功', reward: '12500000' });
    expect(receivedChallengeId).toBe('chal-1');
    expect(receivedNonce).toMatch(/^[0-9a-f]{8}$/);
    expect(nonceValid).toBe(true);
    expect(challengeAuth).toBe('Bearer session-token');
    expect(challengeUserId).toBe('6');
    expect(hits).toEqual([
      'POST /api/user/checkin',
      'GET /api/user/pow/challenge?action=checkin',
      `POST /api/user/checkin?pow_challenge=chal-1&pow_nonce=${receivedNonce}`,
    ]);
  });

  it('handles a non-2xx check-in rejection carrying a PoW message (fetchJson throws path)', async () => {
    const hits: string[] = [];
    let powPosts = 0;
    const baseUrl = await startServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      hits.push(`${req.method} ${req.url}`);
      if (url.pathname === '/api/user/checkin' && req.method === 'POST') {
        if (!url.searchParams.get('pow_challenge')) {
          sendJson(res, { success: false, message: 'PoW challenge and nonce are required' }, 400);
          return;
        }
        powPosts += 1;
        sendJson(res, { success: true, message: '签到成功' });
        return;
      }
      if (url.pathname === '/api/user/pow/challenge' && req.method === 'GET') {
        sendJson(res, {
          success: true,
          data: { challenge_id: 'chal-400', prefix: 'prefix-1', difficulty: 0 },
        });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result).toMatchObject({ success: true, message: '签到成功' });
    expect(powPosts).toBe(1);
    expect(hits).toEqual([
      'POST /api/user/checkin',
      'GET /api/user/pow/challenge?action=checkin',
      'POST /api/user/checkin?pow_challenge=chal-400&pow_nonce=00000000',
    ]);
  });

  it('returns a clear failure and does not POST or probe when the challenge request fails', async () => {
    const hits: string[] = [];
    const baseUrl = await startServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      hits.push(`${req.method} ${req.url}`);
      if (url.pathname === '/api/user/checkin' && req.method === 'POST') {
        sendJson(res, { success: false, message: 'PoW challenge and nonce are required' });
        return;
      }
      if (url.pathname === '/api/user/pow/challenge' && req.method === 'GET') {
        sendJson(res, { success: false, message: 'challenge service unavailable' }, 500);
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result.success).toBe(false);
    expect(result.message).toContain('PoW 挑战获取失败');
    expect(result.message).toContain('challenge service unavailable');
    expect(hits).toEqual([
      'POST /api/user/checkin',
      'GET /api/user/pow/challenge?action=checkin',
    ]);
  });

  it('returns a clear failure and does not POST when PoW solving times out', async () => {
    const hits: string[] = [];
    const baseUrl = await startServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      hits.push(`${req.method} ${req.url}`);
      if (url.pathname === '/api/user/checkin' && req.method === 'POST') {
        sendJson(res, { success: false, message: 'PoW challenge and nonce are required' });
        return;
      }
      if (url.pathname === '/api/user/pow/challenge' && req.method === 'GET') {
        sendJson(res, {
          success: true,
          data: { challenge_id: 'hard', prefix: 'hard-prefix', difficulty: 256 },
        });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });
    config.checkinPowTimeoutMs = 30;
    const startedAt = Date.now();

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(Date.now() - startedAt).toBeLessThan(1_000);
    expect(result.success).toBe(false);
    expect(result.message).toContain('PoW 求解超时');
    expect(hits).toEqual([
      'POST /api/user/checkin',
      'GET /api/user/pow/challenge?action=checkin',
    ]);
  });

  it('refetches a fresh challenge once when the PoW submission is rejected as expired', async () => {
    const hits: string[] = [];
    let challengeCount = 0;
    let powPosts = 0;
    const baseUrl = await startServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      hits.push(`${req.method} ${req.url}`);
      if (url.pathname === '/api/user/checkin' && req.method === 'POST') {
        const challengeId = url.searchParams.get('pow_challenge');
        if (!challengeId) {
          sendJson(res, { success: false, message: 'PoW challenge and nonce are required' });
          return;
        }
        powPosts += 1;
        if (challengeId === 'chal-old') {
          sendJson(res, { success: false, message: 'PoW challenge expired' });
          return;
        }
        sendJson(res, { success: true, message: '签到成功', data: { quota_awarded: 12500000 } });
        return;
      }
      if (url.pathname === '/api/user/pow/challenge' && req.method === 'GET') {
        challengeCount += 1;
        sendJson(res, {
          success: true,
          data: {
            challenge_id: challengeCount === 1 ? 'chal-old' : 'chal-new',
            prefix: 'prefix-1',
            difficulty: 0,
          },
        });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result).toMatchObject({ success: true, message: '签到成功', reward: '12500000' });
    expect(challengeCount).toBe(2);
    expect(powPosts).toBe(2);
    expect(hits).toHaveLength(5);
    expect(hits[4]).toBe('POST /api/user/checkin?pow_challenge=chal-new&pow_nonce=00000000');
  });

  it('stops after one fresh challenge when PoW submissions keep expiring', async () => {
    const hits: string[] = [];
    let challengeCount = 0;
    let powPosts = 0;
    const baseUrl = await startServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      hits.push(`${req.method} ${req.url}`);
      if (url.pathname === '/api/user/checkin' && req.method === 'POST') {
        if (!url.searchParams.get('pow_challenge')) {
          sendJson(res, { success: false, message: 'PoW challenge and nonce are required' });
          return;
        }
        powPosts += 1;
        sendJson(res, { success: false, message: 'PoW challenge expired' });
        return;
      }
      if (url.pathname === '/api/user/pow/challenge' && req.method === 'GET') {
        challengeCount += 1;
        sendJson(res, {
          success: true,
          data: { challenge_id: `chal-${challengeCount}`, prefix: 'prefix-1', difficulty: 0 },
        });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result.success).toBe(false);
    expect(result.message).toContain('PoW 签到失败');
    expect(result.message).toContain('expired');
    expect(challengeCount).toBe(2);
    expect(powPosts).toBe(2);
    expect(hits).toHaveLength(5);
  });

  it('combines a fresh PoW challenge with Turnstile when PoW check-in still requires Turnstile', async () => {
    const hits: string[] = [];
    let challengeCount = 0;
    let combinedUrl = '';
    let combinedValid = false;
    const baseUrl = await startServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      hits.push(`${req.method} ${req.url}`);
      if (url.pathname === '/api/user/checkin' && req.method === 'POST') {
        const turnstile = url.searchParams.get('turnstile');
        const powChallenge = url.searchParams.get('pow_challenge');
        const powNonce = url.searchParams.get('pow_nonce');
        if (!powChallenge) {
          sendJson(res, { success: false, message: 'PoW challenge and nonce are required' });
          return;
        }
        if (!turnstile) {
          sendJson(res, { success: false, message: 'Turnstile token 为空' });
          return;
        }
        combinedUrl = req.url || '';
        combinedValid = turnstile === 'solved-token'
          && powChallenge === 'chal-2'
          && verifyPow('prefix-1', powNonce || '', 0);
        sendJson(res, { success: true, message: '签到成功' });
        return;
      }
      if (url.pathname === '/api/user/pow/challenge' && req.method === 'GET') {
        challengeCount += 1;
        sendJson(res, {
          success: true,
          data: { challenge_id: `chal-${challengeCount}`, prefix: 'prefix-1', difficulty: 0 },
        });
        return;
      }
      if (url.pathname === '/api/status') {
        sendJson(res, { success: true, data: {} });
        return;
      }
      if (url.pathname === '/turnstile') {
        sendJson(res, { errorId: 0, taskId: 'task-1' });
        return;
      }
      if (url.pathname === '/result') {
        sendJson(res, { errorId: 0, solution: { token: 'solved-token' } });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });

    config.turnstileSolverUrl = baseUrl;
    config.turnstileSiteKey = 'site-key';

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result.success).toBe(true);
    expect(challengeCount).toBe(2);
    expect(combinedValid).toBe(true);
    expect(combinedUrl).toContain('turnstile=solved-token');
    expect(combinedUrl).toContain('pow_challenge=chal-2');
    expect(combinedUrl).toMatch(/pow_nonce=[0-9a-f]{8}/);
    expect(hits.some((line) => line.startsWith('POST /api/user/checkin?pow_challenge=chal-1'))).toBe(true);
  });

  it('routes a Turnstile response that asks for PoW into the combined PoW flow', async () => {
    let challengeCount = 0;
    let combinedUrl = '';
    let combinedValid = false;
    const baseUrl = await startServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      if (url.pathname === '/api/user/checkin' && req.method === 'POST') {
        const turnstile = url.searchParams.get('turnstile');
        const powChallenge = url.searchParams.get('pow_challenge');
        const powNonce = url.searchParams.get('pow_nonce');
        if (!turnstile) {
          sendJson(res, { success: false, message: 'Turnstile token 为空' });
          return;
        }
        if (!powChallenge) {
          sendJson(res, { success: false, message: 'PoW challenge and nonce are required' });
          return;
        }
        combinedUrl = req.url || '';
        combinedValid = turnstile === 'solved-token'
          && powChallenge === 'chal-1'
          && verifyPow('prefix-1', powNonce || '', 0);
        sendJson(res, { success: true, message: '签到成功' });
        return;
      }
      if (url.pathname === '/api/user/pow/challenge' && req.method === 'GET') {
        challengeCount += 1;
        sendJson(res, {
          success: true,
          data: { challenge_id: `chal-${challengeCount}`, prefix: 'prefix-1', difficulty: 0 },
        });
        return;
      }
      if (url.pathname === '/api/status') {
        sendJson(res, { success: true, data: {} });
        return;
      }
      if (url.pathname === '/turnstile') {
        sendJson(res, { errorId: 0, taskId: 'task-2' });
        return;
      }
      if (url.pathname === '/result') {
        sendJson(res, { errorId: 0, solution: { token: 'solved-token' } });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });

    config.turnstileSolverUrl = baseUrl;
    config.turnstileSiteKey = 'site-key';

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result.success).toBe(true);
    expect(challengeCount).toBe(1);
    expect(combinedValid).toBe(true);
    expect(combinedUrl).toContain('turnstile=solved-token');
    expect(combinedUrl).toContain('pow_challenge=chal-1');
  });

  it('fails clearly instead of looping when PoW check-in requires Turnstile without a solver', async () => {
    const hits: string[] = [];
    const baseUrl = await startServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      hits.push(`${req.method} ${req.url}`);
      if (url.pathname === '/api/user/checkin' && req.method === 'POST') {
        if (!url.searchParams.get('pow_challenge')) {
          sendJson(res, { success: false, message: 'PoW challenge and nonce are required' });
          return;
        }
        sendJson(res, { success: false, message: 'Turnstile token 为空' });
        return;
      }
      if (url.pathname === '/api/user/pow/challenge' && req.method === 'GET') {
        sendJson(res, {
          success: true,
          data: { challenge_id: 'chal-1', prefix: 'prefix-1', difficulty: 0 },
        });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });
    config.turnstileSolverUrl = '';
    config.turnstileSiteKey = '';

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result.success).toBe(false);
    expect(result.message).toContain('Turnstile');
    expect(hits).toHaveLength(3);
    expect(hits[2]).toBe('POST /api/user/checkin?pow_challenge=chal-1&pow_nonce=00000000');
  });

  it('reuses the PoW flow on the cookie check-in path', async () => {
    const hits: string[] = [];
    const challengeCookies: string[] = [];
    const powCookies: string[] = [];
    const baseUrl = await startServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      hits.push(`${req.method} ${req.url}`);
      if (url.pathname === '/api/user/sign_in' && req.method === 'POST') {
        sendJson(res, { success: false, message: 'sign_in unsupported' });
        return;
      }
      if (url.pathname === '/api/user/checkin' && req.method === 'POST') {
        if (!url.searchParams.get('pow_challenge')) {
          sendJson(res, { success: false, message: 'PoW challenge and nonce are required' });
          return;
        }
        powCookies.push(String(req.headers.cookie || ''));
        sendJson(res, { success: true, message: '签到成功', data: { quota_awarded: 12500000 } });
        return;
      }
      if (url.pathname === '/api/user/pow/challenge' && req.method === 'GET') {
        challengeCookies.push(String(req.headers.cookie || ''));
        sendJson(res, {
          success: true,
          data: { challenge_id: 'cookie-chal', prefix: 'prefix-1', difficulty: 0 },
        });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });

    const result = await new NewApiAdapter().checkin(baseUrl, 'session=abc123', 6);

    expect(result).toMatchObject({ success: true, message: '签到成功', reward: '12500000' });
    expect(challengeCookies).toEqual(['session=abc123']);
    expect(powCookies).toEqual(['session=abc123']);
    expect(hits).toContain('POST /api/user/checkin?pow_challenge=cookie-chal&pow_nonce=00000000');
    expect(hits.some((line) => line.includes('/api/user/self'))).toBe(false);
  });

  it('does not request a PoW challenge on ordinary new-api check-in', async () => {
    const hits: string[] = [];
    const baseUrl = await startServer((req, res) => {
      hits.push(`${req.method} ${req.url}`);
      if (req.url === '/api/user/checkin' && req.method === 'POST') {
        sendJson(res, { success: true, message: '签到成功', data: { reward: '123' } });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result).toEqual({ success: true, message: '签到成功', reward: '123' });
    expect(hits).toEqual(['POST /api/user/checkin']);
  });

  it('keeps ordinary non-PoW check-in failures on the existing path', async () => {
    const hits: string[] = [];
    const baseUrl = await startServer((req, res) => {
      hits.push(`${req.method} ${req.url}`);
      if (req.url === '/api/user/checkin' && req.method === 'POST') {
        sendJson(res, { success: false, message: '今日已签到' });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result).toEqual({ success: false, message: '今日已签到' });
    expect(hits).toEqual(['POST /api/user/checkin']);
  });

  it('skips the PoW flow when CHECKIN_POW_ENABLED is false', async () => {
    const hits: string[] = [];
    const baseUrl = await startServer((req, res) => {
      hits.push(`${req.method} ${req.url}`);
      if (req.url === '/api/user/checkin' && req.method === 'POST') {
        sendJson(res, { success: false, message: 'PoW challenge and nonce are required' });
        return;
      }
      sendJson(res, { success: false, message: 'not found' }, 404);
    });
    config.checkinPowEnabled = false;

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 6);

    expect(result).toEqual({ success: false, message: 'PoW challenge and nonce are required' });
    expect(hits).toEqual(['POST /api/user/checkin']);
  });
});
