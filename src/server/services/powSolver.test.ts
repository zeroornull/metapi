import { describe, expect, it } from 'vitest';
import {
  isPowExpiredMessage,
  isPowRequiredMessage,
  meetsPowDifficulty,
  parsePowChallenge,
  solvePowNonce,
} from './powSolver.js';

describe('powSolver', () => {
  it('recognises PoW-required messages narrowly', () => {
    expect(isPowRequiredMessage('PoW challenge and nonce are required')).toBe(true);
    expect(isPowRequiredMessage('HTTP 400: PoW challenge and nonce are required')).toBe(true);
    expect(isPowRequiredMessage('pow_challenge is required')).toBe(true);
    expect(isPowRequiredMessage('missing pow_nonce')).toBe(true);
    expect(isPowRequiredMessage('Pow challenge is required')).toBe(true);
    expect(isPowRequiredMessage('今日已签到')).toBe(false);
    expect(isPowRequiredMessage('Turnstile token 为空')).toBe(false);
    expect(isPowRequiredMessage('invalid token')).toBe(false);
    expect(isPowRequiredMessage('power required')).toBe(false);
    expect(isPowRequiredMessage('')).toBe(false);
    expect(isPowRequiredMessage(null)).toBe(false);
  });

  it('recognises PoW challenge expiry/invalidity messages', () => {
    expect(isPowExpiredMessage('PoW challenge expired')).toBe(true);
    expect(isPowExpiredMessage('invalid pow_nonce')).toBe(true);
    expect(isPowExpiredMessage('challenge not found')).toBe(true);
    expect(isPowExpiredMessage('invalid token')).toBe(false);
    expect(isPowExpiredMessage('Turnstile challenge expired')).toBe(false);
    expect(isPowExpiredMessage(null)).toBe(false);
  });

  it('parses wrapped and unwrapped challenge payloads', () => {
    const expiresAt = 1_800_000_000;
    expect(parsePowChallenge({
      success: true,
      data: {
        challenge_id: 'chal-1',
        prefix: 'runanytime-pow',
        difficulty: 18,
        expires_at: expiresAt,
      },
    })).toEqual({
      challengeId: 'chal-1',
      prefix: 'runanytime-pow',
      difficulty: 18,
      expiresAtMs: expiresAt * 1_000,
    });

    expect(parsePowChallenge({
      challenge_id: 42,
      prefix: 'prefix-1',
      difficulty: 0,
      expires_at: '2030-01-01T00:00:00.000Z',
    })).toEqual({
      challengeId: '42',
      prefix: 'prefix-1',
      difficulty: 0,
      expiresAtMs: Date.parse('2030-01-01T00:00:00.000Z'),
    });

    expect(parsePowChallenge({
      challenge_id: 'chal-2',
      prefix: 'prefix-1',
      difficulty: 256,
      expires_at: 'not-a-date',
    })).toEqual({
      challengeId: 'chal-2',
      prefix: 'prefix-1',
      difficulty: 256,
    });
  });

  it('rejects malformed challenge payloads', () => {
    expect(parsePowChallenge(null)).toBeNull();
    expect(parsePowChallenge({})).toBeNull();
    expect(parsePowChallenge({ challenge_id: '', prefix: 'p', difficulty: 1 })).toBeNull();
    expect(parsePowChallenge({ challenge_id: 'c', prefix: '', difficulty: 1 })).toBeNull();
    expect(parsePowChallenge({ challenge_id: 'c', prefix: 'p' })).toBeNull();
    expect(parsePowChallenge({ challenge_id: 'c', prefix: 'p', difficulty: -1 })).toBeNull();
    expect(parsePowChallenge({ challenge_id: 'c', prefix: 'p', difficulty: 257 })).toBeNull();
    expect(parsePowChallenge({ challenge_id: 'c', prefix: 'p', difficulty: 1.5 })).toBeNull();
    expect(parsePowChallenge({ challenge_id: 'c', prefix: 'p', difficulty: 'abc' })).toBeNull();
    expect(parsePowChallenge({ challenge_id: 'c', prefix: 123, difficulty: 1 })).toBeNull();
  });

  it('checks leading zero bits against fixed SHA-256 vectors', () => {
    // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    const digest = Buffer.from('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'hex');
    expect(meetsPowDifficulty(digest, 0)).toBe(true);
    expect(meetsPowDifficulty(digest, 1)).toBe(false);

    const synthetic = Buffer.alloc(32);
    synthetic[0] = 0x00;
    synthetic[1] = 0x0f; // 00001111
    expect(meetsPowDifficulty(synthetic, 8)).toBe(true);
    expect(meetsPowDifficulty(synthetic, 12)).toBe(true);
    expect(meetsPowDifficulty(synthetic, 13)).toBe(false);

    const allZero = Buffer.alloc(32);
    expect(meetsPowDifficulty(allZero, 256)).toBe(true);
    const lastBit = Buffer.alloc(32);
    lastBit[31] = 0x01;
    expect(meetsPowDifficulty(lastBit, 256)).toBe(false);
    expect(meetsPowDifficulty(Buffer.alloc(31), 8)).toBe(false);
    expect(meetsPowDifficulty(synthetic, 257)).toBe(false);
    expect(meetsPowDifficulty(synthetic, -1)).toBe(false);
  });

  it('solves a fixed vector with an 8-char lowercase hex nonce', async () => {
    const result = await solvePowNonce({
      prefix: 'metapi-pow-test',
      difficulty: 8,
      timeoutMs: 2_000,
    });

    expect(result).toEqual({ success: true, nonce: '000000d0', attempts: 209 });
  });

  it('solves difficulty 0 with the zero nonce', async () => {
    await expect(solvePowNonce({
      prefix: 'metapi-pow-test',
      difficulty: 0,
      timeoutMs: 2_000,
    })).resolves.toEqual({ success: true, nonce: '00000000', attempts: 1 });
  });

  it('times out on difficulty 256 without throwing', async () => {
    const result = await solvePowNonce({
      prefix: 'metapi-pow-test',
      difficulty: 256,
      timeoutMs: 20,
    });

    expect(result.success).toBe(false);
    if (!result.success) expect(result.error).toContain('PoW 求解超时');
    expect(result.attempts).toBeGreaterThan(0);
  });

  it('rejects expired challenges and caps solving at expires_at minus 1s', async () => {
    await expect(solvePowNonce({
      prefix: 'metapi-pow-test',
      difficulty: 0,
      expiresAtMs: Date.now() - 5_000,
    })).resolves.toMatchObject({ success: false, error: 'PoW 挑战已过期' });

    const startedAt = Date.now();
    const result = await solvePowNonce({
      prefix: 'metapi-pow-test',
      difficulty: 256,
      timeoutMs: 10_000,
      expiresAtMs: Date.now() + 1_000 + 60,
    });
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error).toContain('PoW 求解超时');
    expect(Date.now() - startedAt).toBeLessThan(1_500);
  });

  it('rejects invalid solver inputs without throwing', async () => {
    await expect(solvePowNonce({ prefix: '', difficulty: 1 }))
      .resolves.toMatchObject({ success: false, error: '缺少 PoW prefix' });
    await expect(solvePowNonce({ prefix: 'p', difficulty: 257 }))
      .resolves.toMatchObject({ success: false, error: 'PoW difficulty 无效' });
    await expect(solvePowNonce({ prefix: 'p', difficulty: -1 }))
      .resolves.toMatchObject({ success: false, error: 'PoW difficulty 无效' });
    await expect(solvePowNonce({ prefix: 'p', difficulty: 1.5 }))
      .resolves.toMatchObject({ success: false, error: 'PoW difficulty 无效' });
    await expect(solvePowNonce({ prefix: 'p', difficulty: 1, timeoutMs: 0 }))
      .resolves.toMatchObject({ success: false, error: 'PoW 求解超时' });
  });

  it('yields to the event loop while searching', async () => {
    let timerFired = false;
    const timer = setTimeout(() => {
      timerFired = true;
    }, 10);
    try {
      const result = await solvePowNonce({
        prefix: 'metapi-pow-test',
        difficulty: 256,
        timeoutMs: 120,
      });
      expect(result.success).toBe(false);
      expect(timerFired).toBe(true);
    } finally {
      clearTimeout(timer);
    }
  });
});
