import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NewApiAdapter } from './newApi.js';

vi.mock('../siteProxy.js', () => ({
  withSiteProxyRequestInit: (_url: string, init: RequestInit) => init,
}));

function connectTimeoutError(): TypeError {
  return new TypeError('fetch failed', {
    cause: Object.assign(new Error('Connect Timeout Error'), { code: 'UND_ERR_CONNECT_TIMEOUT' }),
  });
}

function rejectOnAbort(_url: string, init?: { signal?: AbortSignal }): Promise<never> {
  return new Promise((_resolve, reject) => {
    const signal = init?.signal;
    if (!signal) {
      reject(new Error('missing request timeout signal'));
      return;
    }
    signal.addEventListener('abort', () => reject(signal.reason), { once: true });
  });
}

class FastRetryNewApiAdapter extends NewApiAdapter {
  protected override get checkinRetryDelaysMs(): readonly number[] {
    return [0, 0];
  }
}

class ShortTimeoutNewApiAdapter extends NewApiAdapter {
  protected override get requestTimeoutMs(): number {
    return 20;
  }

  protected override get checkinRetryDelaysMs(): readonly number[] {
    return [0, 0];
  }

  protected override get balanceTotalTimeoutMs(): number {
    return 30;
  }
}

describe('NewApiAdapter network timeout and retry', () => {
  beforeEach(() => {
    fetchMock.mockReset();
  });

  it('retries check-in on UND_ERR_CONNECT_TIMEOUT and attaches an AbortSignal timeout', async () => {
    fetchMock
      .mockRejectedValueOnce(connectTimeoutError())
      .mockRejectedValueOnce(connectTimeoutError())
      .mockResolvedValueOnce(Response.json({ success: true, message: 'ok' }));

    const result = await new FastRetryNewApiAdapter().checkin('https://site.example', 'token', 17);

    expect(result).toMatchObject({ success: true, message: 'ok' });
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(fetchMock.mock.calls[0]?.[1]?.signal).toBeInstanceOf(AbortSignal);
  });

  it('reports the undici cause code after network retries are exhausted', async () => {
    fetchMock.mockRejectedValue(connectTimeoutError());

    const result = await new FastRetryNewApiAdapter().checkin('https://site.example', 'token', 17);

    expect(result).toEqual({ success: false, message: 'fetch failed (UND_ERR_CONNECT_TIMEOUT)' });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('aborts check-in requests on timeout and retries a bounded number of times', async () => {
    fetchMock.mockImplementation(rejectOnAbort);

    const result = await new ShortTimeoutNewApiAdapter().checkin('https://site.example', 'token', 17);

    expect(result.success).toBe(false);
    expect(result.message).toContain('TimeoutError');
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('bounds getBalance with a total timeout and does not multiply requests after a timeout', async () => {
    fetchMock.mockImplementation(rejectOnAbort);
    const startedAt = Date.now();

    await expect(new ShortTimeoutNewApiAdapter().getBalance('https://site.example', 'token', 17))
      .rejects.toThrow('TimeoutError');

    expect(Date.now() - startedAt).toBeLessThan(1_000);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('skips cookie and user-id probes when the direct balance request fails with a network error', async () => {
    fetchMock.mockRejectedValue(connectTimeoutError());

    await expect(new NewApiAdapter().getBalance('https://site.example', 'token', 17))
      .rejects.toThrow('fetch failed (UND_ERR_CONNECT_TIMEOUT)');

    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('skips user-id probing when cookie fallback already reports a non user-id auth failure', async () => {
    fetchMock.mockImplementation(async () => Response.json({
      success: false,
      message: '无权进行此操作，access token 无效',
    }));

    await expect(new NewApiAdapter().getBalance('https://site.example', 'token', 17))
      .rejects.toThrow('access token');

    // 直接请求 1 次 + session/token 两个 cookie 各 1 次，不再进入 userId 暴力探测。
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});
