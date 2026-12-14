/**
 * Cloudflare Turnstile solver client.
 *
 * new-api sites with `turnstile_check` enabled require a one-time Turnstile
 * token on `POST /api/user/checkin?turnstile=<token>`.  When a solver endpoint
 * is configured (TURNSTILE_SOLVER_URL), this module asks it for a token and
 * polls until the browser worker returns one.
 *
 * The client speaks the HTTP contract used by both deployed solvers:
 *   GET  {solverUrl}/turnstile?url=<site>&sitekey=<key> -> { taskId }
 *   GET  {solverUrl}/result?id=<taskId>                 -> { solution: { token } }
 * Also accepts the taozhiyu variant (POST /turnstile -> task_id,
 * GET /result?id= -> { status: 'success', data: { token } }).
 */

import { sleep } from '../shared/async.js';

export interface TurnstileSolveInput {
  siteUrl: string;
  siteKey: string;
  solverUrl: string;
  apiKey?: string;
  timeoutMs?: number;
  pollIntervalMs?: number;
}

export type TurnstileSolveResult =
  | { success: true; token: string }
  | { success: false; error: string };

const DEFAULT_TIMEOUT_MS = 90_000;
const DEFAULT_POLL_INTERVAL_MS = 1_000;

export function isTurnstileRequiredMessage(message: string | null | undefined): boolean {
  if (!message) return false;
  const text = message.toLowerCase();
  return (
    text.includes('turnstile token 为空')
    || (text.includes('turnstile')
      && (text.includes('token')
        || text.includes('校验')
        || text.includes('验证')
        || text.includes('verification')
        || text.includes('verify')))
  );
}

function extractToken(body: unknown): string {
  const payload = body as {
    solution?: { token?: unknown };
    data?: { token?: unknown };
    token?: unknown;
  } | null;
  const value = payload?.solution?.token ?? payload?.data?.token ?? payload?.token;
  return typeof value === 'string' ? value.trim() : '';
}

function solverHeaders(apiKey?: string): Record<string, string> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
  return headers;
}

function readError(body: unknown): string {
  const payload = body as { error?: unknown; message?: unknown } | null;
  const message = payload?.error ?? payload?.message;
  if (typeof message === 'string' && message.trim()) return message.trim();
  return '';
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

export async function solveTurnstileToken(input: TurnstileSolveInput): Promise<TurnstileSolveResult> {
  const solverUrl = (input.solverUrl || '').trim().replace(/\/+$/, '');
  const siteUrl = (input.siteUrl || '').trim();
  const siteKey = (input.siteKey || '').trim();
  if (!solverUrl) return { success: false, error: 'Turnstile solver URL 未配置' };
  if (!siteUrl || !siteKey) return { success: false, error: '缺少站点地址或 Turnstile site key' };

  const timeoutMs = input.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const pollIntervalMs = input.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  const deadline = Date.now() + timeoutMs;
  const headers = solverHeaders(input.apiKey);

  let taskId = '';
  try {
    const createUrl = new URL('/turnstile', `${solverUrl}/`);
    createUrl.searchParams.set('url', siteUrl);
    createUrl.searchParams.set('sitekey', siteKey);
    const response = await fetch(createUrl, {
      headers,
      signal: AbortSignal.timeout(Math.min(30_000, timeoutMs)),
    });
    if (!response.ok) return { success: false, error: `Turnstile solver HTTP ${response.status}` };
    const body = await readJson(response);
    const directToken = extractToken(body);
    if (directToken) return { success: true, token: directToken };
    const payload = body as { taskId?: unknown; task_id?: unknown; id?: unknown } | null;
    taskId = String(payload?.taskId ?? payload?.task_id ?? payload?.id ?? '').trim();
    if (!taskId) return { success: false, error: readError(body) || 'Turnstile solver 未返回 taskId' };
  } catch (error) {
    return { success: false, error: `Turnstile solver 请求失败: ${error instanceof Error ? error.message : String(error)}` };
  }

  while (Date.now() < deadline) {
    try {
      const resultUrl = new URL('/result', `${solverUrl}/`);
      resultUrl.searchParams.set('id', taskId);
      const response = await fetch(resultUrl, {
        headers,
        signal: AbortSignal.timeout(Math.min(30_000, Math.max(1_000, deadline - Date.now()))),
      });
      if (!response.ok) {
        if (response.status >= 500) return { success: false, error: `Turnstile solver HTTP ${response.status}` };
      } else {
        const body = await readJson(response);
        const token = extractToken(body);
        if (token) return { success: true, token };
        const payload = body as { status?: unknown; errorId?: unknown; error?: unknown } | null;
        if (payload?.status === 'error') return { success: false, error: readError(body) || 'Turnstile solver 返回错误' };
        if (typeof payload?.errorId === 'number' && payload.errorId !== 0) {
          return { success: false, error: readError(body) || `Turnstile solver errorId ${payload.errorId}` };
        }
      }
    } catch {
      // Transient polling failures are retried until the deadline.
    }
    if (Date.now() + pollIntervalMs >= deadline) break;
    await sleep(pollIntervalMs);
  }

  return { success: false, error: 'Turnstile solver 超时' };
}
