import '../../test-fixtures/isolatedDb.js';
import { afterEach, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { config } from '../../config.js';
import { NewApiAdapter } from './newApi.js';

const servers: Server[] = [];
const originalSolverUrl = config.turnstileSolverUrl;
const originalSiteKey = config.turnstileSiteKey;
const originalApiKey = config.turnstileSolverApiKey;

afterEach(async () => {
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

describe('NewApiAdapter Turnstile check-in', () => {
  it('retries with a solver token when check-in reports an empty Turnstile token', async () => {
    const hits: string[] = [];
    const baseUrl = await startServer((req, res) => {
      hits.push(`${req.method} ${req.url}`);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url === '/api/user/checkin' && req.method === 'POST') {
        res.end(JSON.stringify({ success: false, message: 'Turnstile token 为空' }));
        return;
      }
      if (req.url?.startsWith('/turnstile')) {
        res.end(JSON.stringify({ errorId: 0, taskId: 'task-1' }));
        return;
      }
      if (req.url?.startsWith('/result')) {
        res.end(JSON.stringify({ errorId: 0, solution: { token: 'solved-token' } }));
        return;
      }
      if (req.url === '/api/user/checkin?turnstile=solved-token' && req.method === 'POST') {
        res.end(JSON.stringify({ success: true, message: '签到成功', data: { quota_awarded: 375319 } }));
        return;
      }
      res.end(JSON.stringify({ success: false, message: 'not found' }));
    });

    config.turnstileSolverUrl = baseUrl;
    config.turnstileSiteKey = 'site-key';

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 2573);

    expect(result).toEqual({ success: true, message: '签到成功', reward: '375319' });
    expect(hits).toContain('POST /api/user/checkin?turnstile=solved-token');
    expect(hits.some((line) => line.includes('/turnstile?') && line.includes('sitekey=site-key'))).toBe(true);
  });

  it('reads the site key from /api/status when TURNSTILE_SITE_KEY is empty', async () => {
    const baseUrl = await startServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url === '/api/user/checkin' && req.method === 'POST') {
        res.end(JSON.stringify({ success: false, message: 'Turnstile token 为空' }));
        return;
      }
      if (req.url === '/api/status') {
        res.end(JSON.stringify({ success: true, data: { turnstile_check: true, turnstile_site_key: 'status-site-key' } }));
        return;
      }
      if (req.url?.startsWith('/turnstile')) {
        expect(req.url).toContain('sitekey=status-site-key');
        res.end(JSON.stringify({ errorId: 0, taskId: 'task-2' }));
        return;
      }
      if (req.url?.startsWith('/result')) {
        res.end(JSON.stringify({ errorId: 0, solution: { token: 'solved-token-2' } }));
        return;
      }
      if (req.url === '/api/user/checkin?turnstile=solved-token-2' && req.method === 'POST') {
        res.end(JSON.stringify({ success: true, message: '签到成功' }));
        return;
      }
      res.end(JSON.stringify({ success: false, message: 'not found' }));
    });

    config.turnstileSolverUrl = baseUrl;
    config.turnstileSiteKey = '';

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 2573);

    expect(result.success).toBe(true);
  });

  it('prefers the site-reported site key over a global TURNSTILE_SITE_KEY', async () => {
    const baseUrl = await startServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url === '/api/user/checkin' && req.method === 'POST') {
        res.end(JSON.stringify({ success: false, message: 'Turnstile token 为空' }));
        return;
      }
      if (req.url === '/api/status') {
        res.end(JSON.stringify({ success: true, data: { turnstile_check: true, turnstile_site_key: 'status-site-key' } }));
        return;
      }
      if (req.url?.startsWith('/turnstile')) {
        expect(req.url).toContain('sitekey=status-site-key');
        expect(req.url).not.toContain('global-site-key');
        res.end(JSON.stringify({ errorId: 0, taskId: 'task-3' }));
        return;
      }
      if (req.url?.startsWith('/result')) {
        res.end(JSON.stringify({ errorId: 0, solution: { token: 'solved-token-3' } }));
        return;
      }
      if (req.url === '/api/user/checkin?turnstile=solved-token-3' && req.method === 'POST') {
        res.end(JSON.stringify({ success: true, message: '签到成功' }));
        return;
      }
      res.end(JSON.stringify({ success: false, message: 'not found' }));
    });

    config.turnstileSolverUrl = baseUrl;
    config.turnstileSiteKey = 'global-site-key';

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 2573);

    expect(result.success).toBe(true);
  });

  it('keeps the original Turnstile message when no solver is configured', async () => {
    const baseUrl = await startServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, message: 'Turnstile token 为空' }));
    });

    config.turnstileSolverUrl = '';
    config.turnstileSiteKey = '';

    const result = await new NewApiAdapter().checkin(baseUrl, 'session-token', 2573);

    expect(result).toEqual({ success: false, message: 'Turnstile token 为空' });
  });
});
