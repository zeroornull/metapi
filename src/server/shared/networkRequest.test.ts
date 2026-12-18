import { describe, expect, it, vi } from 'vitest';
import {
  describeErrorCause,
  isRetryableNetworkError,
  retryOnNetworkError,
  withRequestTimeoutSignal,
} from './networkRequest.js';

function fetchFailedWith(cause: unknown): TypeError {
  return new TypeError('fetch failed', { cause });
}

describe('服务端网络请求超时与重试工具', () => {
  it('为请求附加超时信号并保留已有信号', () => {
    const first = withRequestTimeoutSignal({ method: 'POST' }, 1_000);
    expect(first.method).toBe('POST');
    expect(first.signal).toBeInstanceOf(AbortSignal);
    expect(first.signal?.aborted).toBe(false);

    const existing = new AbortController();
    const combined = withRequestTimeoutSignal({ signal: existing.signal }, 1_000);
    expect(combined.signal).toBeInstanceOf(AbortSignal);
    existing.abort();
    expect(combined.signal?.aborted).toBe(true);

    const untouched = withRequestTimeoutSignal({ method: 'GET' }, 0);
    expect(untouched.signal).toBeUndefined();
  });

  it('透传错误链上的 cause code、超时名称或消息', () => {
    expect(describeErrorCause(new Error('plain'))).toBeNull();
    expect(describeErrorCause(fetchFailedWith(Object.assign(new Error('Connect Timeout Error'), {
      code: 'UND_ERR_CONNECT_TIMEOUT',
    })))).toBe('UND_ERR_CONNECT_TIMEOUT');
    expect(describeErrorCause(fetchFailedWith(new Error('socket hang up')))).toBe('socket hang up');

    const timeout = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
    expect(describeErrorCause(timeout)).toBe('TimeoutError');
    expect(describeErrorCause(new Error('outer', { cause: new Error('middle', {
      cause: Object.assign(new Error('inner'), { code: 'ECONNRESET' }),
    }) }))).toBe('ECONNRESET');
  });

  it('只把网络/超时类错误判定为可重试', () => {
    expect(isRetryableNetworkError(fetchFailedWith(Object.assign(new Error('connect'), {
      code: 'UND_ERR_CONNECT_TIMEOUT',
    })))).toBe(true);
    expect(isRetryableNetworkError(fetchFailedWith(Object.assign(new Error('reset'), {
      code: 'ECONNRESET',
    })))).toBe(true);
    expect(isRetryableNetworkError(new TypeError('fetch failed'))).toBe(true);
    expect(isRetryableNetworkError(new DOMException('timeout', 'TimeoutError'))).toBe(true);
    expect(isRetryableNetworkError(new Error('fetch failed (UND_ERR_CONNECT_TIMEOUT)'))).toBe(true);

    expect(isRetryableNetworkError(new Error('HTTP 400: bad request'))).toBe(false);
    expect(isRetryableNetworkError(new Error('HTTP 401: access token required'))).toBe(false);
    expect(isRetryableNetworkError(new SyntaxError("Unexpected token '<'"))).toBe(false);
    expect(isRetryableNetworkError(new Error('今日已签到'))).toBe(false);
  });

  it('网络错误按给定退避重试并在成功后返回', async () => {
    const error = fetchFailedWith(Object.assign(new Error('connect timeout'), {
      code: 'UND_ERR_CONNECT_TIMEOUT',
    }));
    const operation = vi.fn()
      .mockRejectedValueOnce(error)
      .mockRejectedValueOnce(error)
      .mockResolvedValue('ok');
    const onRetry = vi.fn();

    await expect(retryOnNetworkError(operation, { retryDelaysMs: [0, 0], onRetry })).resolves.toBe('ok');
    expect(operation).toHaveBeenCalledTimes(3);
    expect(onRetry.mock.calls.map((call) => call[2])).toEqual([0, 0]);
  });

  it('重试次数耗尽后抛出最后一次错误，且不重试业务失败', async () => {
    const error = fetchFailedWith(Object.assign(new Error('reset'), { code: 'ECONNRESET' }));
    const exhausted = vi.fn().mockRejectedValue(error);
    await expect(retryOnNetworkError(exhausted, { retryDelaysMs: [0, 0] })).rejects.toBe(error);
    expect(exhausted).toHaveBeenCalledTimes(3);

    const businessError = new Error('HTTP 400: already checked in');
    const business = vi.fn().mockRejectedValue(businessError);
    await expect(retryOnNetworkError(business, { retryDelaysMs: [0, 0] })).rejects.toBe(businessError);
    expect(business).toHaveBeenCalledTimes(1);
  });
});
