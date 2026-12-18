import type { RequestInit as UndiciRequestInit } from 'undici';
import { sleep } from './async.js';

/** 平台管理接口（签到、余额、令牌等）单次请求的默认超时。 */
export const PLATFORM_REQUEST_TIMEOUT_MS = 15_000;
/** getBalance 整个串行探测流程的总时限，避免多层 cookie / userId 探测无限放大。 */
export const BALANCE_TOTAL_TIMEOUT_MS = 20_000;
/** 今日收入日志补查的总时限。 */
export const INCOME_LOG_TOTAL_TIMEOUT_MS = 20_000;
/** 签到网络错误重试退避：最多重试 2 次（500ms、1s）。 */
export const CHECKIN_RETRY_DELAYS_MS: readonly number[] = [500, 1_000];

const RETRYABLE_NETWORK_CODES = new Set([
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
  'UND_ERR_SOCKET',
  'UND_ERR_CLOSED',
  'ECONNRESET',
  'ECONNREFUSED',
  'ETIMEDOUT',
  'EPIPE',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EHOSTUNREACH',
  'ENETUNREACH',
]);

const RETRYABLE_NETWORK_CODE_PATTERN = /\b(UND_ERR_[A-Z_]+|ECONNRESET|ECONNREFUSED|ETIMEDOUT|EPIPE|ENOTFOUND|EAI_AGAIN|EHOSTUNREACH|ENETUNREACH)\b/;
const RETRYABLE_NETWORK_MESSAGE_PATTERN = /socket hang up|other side closed|connection reset|connect timeout|headers timeout|body timeout/i;

type ErrorLike = {
  name?: unknown;
  message?: unknown;
  code?: unknown;
  cause?: unknown;
  errors?: unknown;
};

function collectErrorChain(error: unknown): ErrorLike[] {
  const chain: ErrorLike[] = [];
  const visited = new Set<unknown>();

  const visit = (value: unknown) => {
    if (!value || typeof value !== 'object' || visited.has(value)) return;
    visited.add(value);
    const node = value as ErrorLike;
    chain.push(node);
    if (node.cause) visit(node.cause);
    if (Array.isArray(node.errors)) {
      for (const nested of node.errors) visit(nested);
    }
  };

  visit(error);
  return chain;
}

/**
 * 给 undici 请求补上显式超时信号；已有信号会与超时信号合并，二者任一触发即中止。
 */
export function withRequestTimeoutSignal(
  options: UndiciRequestInit | undefined,
  timeoutMs: number,
): UndiciRequestInit {
  const baseOptions = { ...(options ?? {}) };
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return baseOptions;
  }

  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const existingSignal = baseOptions.signal;
  baseOptions.signal = existingSignal && existingSignal !== timeoutSignal
    ? AbortSignal.any([existingSignal, timeoutSignal])
    : timeoutSignal;
  return baseOptions;
}

/**
 * 提取错误链上可用于展示的 cause 标识：优先字符串 code，其次超时/中止名称或 cause 消息。
 */
export function describeErrorCause(error: unknown): string | null {
  const chain = collectErrorChain(error);
  if (chain.length === 0) return null;

  for (let index = 1; index < chain.length; index += 1) {
    const node = chain[index];
    const code = typeof node.code === 'string' ? node.code.trim() : '';
    if (code) return code;
  }
  for (let index = 1; index < chain.length; index += 1) {
    const node = chain[index];
    const name = typeof node.name === 'string' ? node.name.trim() : '';
    if (name === 'TimeoutError' || name === 'AbortError') return name;
  }
  for (let index = 1; index < chain.length; index += 1) {
    const node = chain[index];
    const message = typeof node.message === 'string' ? node.message.trim() : '';
    if (message) return message;
  }

  const root = chain[0];
  const rootCode = typeof root.code === 'string' ? root.code.trim() : '';
  if (rootCode) return rootCode;
  const rootName = typeof root.name === 'string' ? root.name.trim() : '';
  if (rootName === 'TimeoutError' || rootName === 'AbortError') return rootName;
  return null;
}

/** 仅把网络/超时类失败视为可重试；HTTP 4xx 业务失败与 JSON 解析错误不重试。 */
export function isRetryableNetworkError(error: unknown): boolean {
  for (const node of collectErrorChain(error)) {
    const code = typeof node.code === 'string' ? node.code.trim().toUpperCase() : '';
    if (code && RETRYABLE_NETWORK_CODES.has(code)) return true;
    const name = typeof node.name === 'string' ? node.name.trim() : '';
    if (name === 'TimeoutError' || name === 'AbortError') return true;
    const message = typeof node.message === 'string' ? node.message.trim() : '';
    if (!message) continue;
    if (/^fetch failed\b/i.test(message)) return true;
    if (RETRYABLE_NETWORK_CODE_PATTERN.test(message)) return true;
    if (RETRYABLE_NETWORK_MESSAGE_PATTERN.test(message)) return true;
  }
  return false;
}

export async function retryOnNetworkError<T>(
  operation: (attempt: number) => Promise<T>,
  options: {
    retryDelaysMs?: readonly number[];
    onRetry?: (error: unknown, attempt: number, delayMs: number) => void;
  } = {},
): Promise<T> {
  const retryDelaysMs = options.retryDelaysMs ?? CHECKIN_RETRY_DELAYS_MS;
  let attempt = 0;
  while (true) {
    try {
      return await operation(attempt);
    } catch (error) {
      const delayMs = retryDelaysMs[attempt];
      if (delayMs === undefined || !isRetryableNetworkError(error)) throw error;
      attempt += 1;
      options.onRetry?.(error, attempt, delayMs);
      await sleep(delayMs);
    }
  }
}
