import { afterEach, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { isTurnstileRequiredMessage, solveTurnstileToken } from './turnstileSolver.js';

const servers: Server[] = [];

async function startServer(handler: Parameters<typeof createServer>[0]): Promise<string> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

afterEach(async () => {
  while (servers.length > 0) {
    const server = servers.pop()!;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

describe('turnstileSolver', () => {
  it('recognises Turnstile-required messages', () => {
    expect(isTurnstileRequiredMessage('Turnstile token 为空')).toBe(true);
    expect(isTurnstileRequiredMessage('Turnstile verification failed')).toBe(true);
    expect(isTurnstileRequiredMessage('今日已签到')).toBe(false);
    expect(isTurnstileRequiredMessage('')).toBe(false);
  });

  it('requests a token and polls until the solver returns a solution', async () => {
    const calls: string[] = [];
    let resultPolls = 0;
    const baseUrl = await startServer((req, res) => {
      calls.push(req.url || '');
      if (req.url?.startsWith('/turnstile')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ errorId: 0, taskId: 'task-1' }));
        return;
      }
      if (req.url?.startsWith('/result')) {
        resultPolls += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (resultPolls === 1) {
          res.end(JSON.stringify({ status: 'processing' }));
        } else {
          res.end(JSON.stringify({ errorId: 0, solution: { token: 'solved-token' } }));
        }
        return;
      }
      res.writeHead(404).end();
    });

    const result = await solveTurnstileToken({
      siteUrl: 'https://api.example.test',
      siteKey: 'site-key',
      solverUrl: baseUrl,
      timeoutMs: 2_000,
      pollIntervalMs: 5,
    });

    expect(result).toEqual({ success: true, token: 'solved-token' });
    expect(calls[0]).toContain('url=https%3A%2F%2Fapi.example.test');
    expect(calls[0]).toContain('sitekey=site-key');
    expect(resultPolls).toBe(2);
  });

  it('accepts the taozhiyu task_id/data.token response shape', async () => {
    const baseUrl = await startServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url?.startsWith('/turnstile')) res.end(JSON.stringify({ status: 'created', task_id: 'task-2' }));
      else res.end(JSON.stringify({ status: 'success', data: { token: 'other-token' } }));
    });

    await expect(solveTurnstileToken({
      siteUrl: 'https://api.example.test',
      siteKey: 'site-key',
      solverUrl: baseUrl,
      timeoutMs: 2_000,
      pollIntervalMs: 5,
    })).resolves.toEqual({ success: true, token: 'other-token' });
  });

  it('fails when the solver never returns a token', async () => {
    const baseUrl = await startServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url?.startsWith('/turnstile')) res.end(JSON.stringify({ errorId: 0, taskId: 'task-3' }));
      else res.end(JSON.stringify({ status: 'processing' }));
    });

    const result = await solveTurnstileToken({
      siteUrl: 'https://api.example.test',
      siteKey: 'site-key',
      solverUrl: baseUrl,
      timeoutMs: 30,
      pollIntervalMs: 5,
    });

    expect(result.success).toBe(false);
  });
});
