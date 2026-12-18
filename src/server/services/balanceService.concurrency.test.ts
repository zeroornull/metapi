import { fetchMock } from '../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const adapterMock = {
  getBalance: vi.fn(),
  login: vi.fn(),
};

const selectAllMock = vi.fn();
const selectGetMock = vi.fn();
const updateSetMock = vi.fn();
const reportTokenExpiredMock = vi.fn();
const setAccountRuntimeHealthMock = vi.fn();
const extractRuntimeHealthMock = vi.fn();

vi.mock('../db/index.js', () => {
  const selectChain = {
    all: () => selectAllMock(),
    get: () => selectGetMock(),
    where: () => selectChain,
    innerJoin: () => selectChain,
    from: () => selectChain,
  };

  const updateWhereChain = {
    run: () => ({ changes: 1 }),
  };

  const updateSetChain = {
    where: () => updateWhereChain,
  };

  const insertChain = {
    run: () => ({}),
    values: (..._args: unknown[]) => insertChain,
  };

  const database = {
    select: () => selectChain,
    update: () => ({
      set: (updates: Record<string, unknown>) => {
        updateSetMock(updates);
        return updateSetChain;
      },
    }),
    insert: () => insertChain,
    transaction: async (operation: (tx: object) => unknown) => operation(database),
  };

  return {
    runtimeDbDialect: 'sqlite',
    db: database,
    schema: {
      accounts: { id: 'id', siteId: 'siteId', status: 'status', extraConfig: 'extraConfig' },
      sites: { id: 'id' },
      events: {},
      settings: { key: 'key' },
      accountTokens: {},
    },
  };
});

vi.mock('./platforms/index.js', () => ({
  getAdapter: () => adapterMock,
}));

vi.mock('./alertService.js', () => ({
  reportTokenExpired: (...args: unknown[]) => reportTokenExpiredMock(...args),
}));

vi.mock('./notifyService.js', () => ({
  sendNotification: vi.fn(),
}));

vi.mock('./accountCredentialService.js', () => ({
  decryptAccountPassword: vi.fn(),
}));

vi.mock('./accountHealthService.js', () => ({
  setAccountRuntimeHealth: (...args: unknown[]) => setAccountRuntimeHealthMock(...args),
  extractRuntimeHealth: (...args: unknown[]) => extractRuntimeHealthMock(...args),
}));

vi.mock('../siteProxy.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../siteProxy.js')>();
  return {
    ...actual,
    withAccountProxyOverride: (_proxyUrl: string | null | undefined, fn: () => Promise<unknown>) => fn(),
    withSiteProxyRequestInit: async (_url: string, init: RequestInit) => init,
  };
});

function buildAccountRow(index: number) {
  return {
    accounts: {
      id: index,
      username: `user-${index}`,
      accessToken: `token-${index}`,
      status: 'active',
      extraConfig: null,
      identityRevision: 1,
    },
    sites: {
      id: index,
      name: `site-${index}`,
      url: `https://site-${index}.example`,
      platform: 'new-api',
    },
  };
}

describe('balanceService timeout and concurrency limits', () => {
  beforeEach(() => {
    adapterMock.getBalance.mockReset();
    adapterMock.login.mockReset();
    selectAllMock.mockReset();
    selectGetMock.mockReset();
    updateSetMock.mockReset();
    reportTokenExpiredMock.mockReset();
    setAccountRuntimeHealthMock.mockReset();
    extractRuntimeHealthMock.mockReset();
    fetchMock.mockReset();

    extractRuntimeHealthMock.mockReturnValue(null);
    selectGetMock.mockImplementation(() => ({ extraConfig: null }));
  });

  it('caps refreshAllBalances concurrency at 4', async () => {
    const accountRows = Array.from({ length: 9 }, (_, index) => buildAccountRow(index + 1));
    // refreshAllBalances 直接查询 accounts，随后每个 refreshBalance 再联表读取账号与站点。
    selectAllMock
      .mockReturnValueOnce(accountRows.map((row) => row.accounts))
      .mockReturnValue(accountRows);

    let active = 0;
    let peak = 0;
    adapterMock.getBalance.mockImplementation(async () => {
      active += 1;
      peak = Math.max(peak, active);
      await new Promise((resolve) => setTimeout(resolve, 10));
      active -= 1;
      return { balance: 10, used: 1, quota: 11, todayIncome: 0 };
    });

    const { refreshAllBalances } = await import('./balanceService.js');
    const results = await refreshAllBalances();

    expect(results).toHaveLength(9);
    expect(results.map((item) => item.accountId)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    expect(results.every((item) => item.balance === 10)).toBe(true);
    expect(peak).toBe(4);
  });

  it('times out today income log fallback and stops issuing further log requests', async () => {
    let capturedSignal: AbortSignal | undefined;
    fetchMock.mockImplementation((_url: string, init?: { signal?: AbortSignal }) => {
      capturedSignal = init?.signal;
      return new Promise((_resolve, reject) => {
        const signal = init?.signal;
        if (!signal) {
          reject(new Error('missing timeout signal'));
          return;
        }
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      });
    });

    const { fetchTodayIncomeFromLogs } = await import('./balanceService.js');
    const startedAt = Date.now();
    const result = await fetchTodayIncomeFromLogs({
      baseUrl: 'https://site.example',
      accessToken: 'token',
      platform: 'new-api',
      timeoutMs: 30,
    });

    expect(result).toBeNull();
    expect(Date.now() - startedAt).toBeLessThan(1_000);
    expect(capturedSignal).toBeInstanceOf(AbortSignal);
    expect(capturedSignal?.aborted).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('still returns today income when log requests complete before the timeout', async () => {
    fetchMock
      .mockResolvedValueOnce(Response.json({ data: { items: [], total: 0 } }))
      .mockResolvedValueOnce(Response.json({
        data: {
          items: [{ quota: 0, content: '签到奖励 2.083650 额度' }],
          total: 1,
        },
      }));

    const { fetchTodayIncomeFromLogs } = await import('./balanceService.js');
    const result = await fetchTodayIncomeFromLogs({
      baseUrl: 'https://site.example',
      accessToken: 'token',
      platform: 'new-api',
      timeoutMs: 1_000,
    });

    expect(result).toBeCloseTo(2.08365, 6);
  });
});
