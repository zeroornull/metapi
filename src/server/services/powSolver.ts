/**
 * Proof-of-work challenge solver for new-api forks that gate check-in behind
 * a SHA-256 PoW challenge (e.g. runanytime.hxi.me with `pow_enabled`).
 *
 * Protocol:
 *   GET  {baseUrl}/api/user/pow/challenge?action=checkin
 *     -> data { challenge_id, prefix, difficulty, expires_at? }
 *   Find an 8-char lowercase hex nonce (counter 0..0xffffffff) such that
 *   SHA-256(prefix + nonce) starts with `difficulty` zero bits.
 *   POST {baseUrl}/api/user/checkin?pow_challenge=<id>&pow_nonce=<nonce>
 */

import { createHash } from 'node:crypto';
import { parseFiniteNumber } from '../shared/numbers.js';
import { asTrimmedString, isRecord } from '../shared/values.js';

export const DEFAULT_POW_TIMEOUT_MS = 20_000;

const POW_EXPIRY_SAFETY_MARGIN_MS = 1_000;
const POW_SOLVE_CHUNK_SIZE = 4_096;
const POW_DEADLINE_CHECK_INTERVAL = 256;
const POW_MAX_NONCE = 0xffff_ffff;

const POW_REQUIRED_MESSAGE_PATTERN =
  /pow[ _-]*challenge[ _-]+and[ _-]+nonce|pow_challenge|pow_nonce|pow[ _-]*(?:challenge|nonce)[ _-]+(?:is[ _-]+)?required/i;

export interface PowChallenge {
  challengeId: string;
  prefix: string;
  difficulty: number;
  expiresAtMs?: number;
}

export type PowSolveResult =
  | { success: true; nonce: string; attempts: number }
  | { success: false; error: string; attempts: number };

export function isPowRequiredMessage(message: string | null | undefined): boolean {
  if (!message) return false;
  return POW_REQUIRED_MESSAGE_PATTERN.test(message);
}

export function isPowExpiredMessage(message: string | null | undefined): boolean {
  if (!message) return false;
  const text = message.toLowerCase();
  if (text.includes('turnstile')) return false;
  if (/(pow|nonce)/.test(text)) {
    return /expired|invalid|not\s*found|过期|失效|无效/.test(text);
  }
  return /challenge[^.\n]{0,40}(expired|invalid|not\s*found|过期|失效|无效)/.test(text);
}

function parsePowExpiresAt(value: unknown): number | undefined {
  const numeric = parseFiniteNumber(value);
  if (numeric !== undefined) {
    if (numeric <= 0) return undefined;
    // Unix seconds vs epoch milliseconds: current epoch seconds are ~1e9.
    return numeric >= 1e12 ? numeric : numeric * 1_000;
  }
  if (typeof value === 'string' && value.trim()) {
    const parsed = Date.parse(value.trim());
    return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
  }
  return undefined;
}

export function parsePowChallenge(payload: unknown): PowChallenge | null {
  if (!isRecord(payload)) return null;
  const data = isRecord(payload.data) ? payload.data : payload;

  const rawChallengeId = data.challenge_id ?? data.challengeId;
  const challengeId = typeof rawChallengeId === 'number' && Number.isFinite(rawChallengeId)
    ? String(rawChallengeId)
    : asTrimmedString(rawChallengeId);
  const prefix = typeof data.prefix === 'string' ? data.prefix : '';
  const difficulty = parseFiniteNumber(data.difficulty);

  if (!challengeId || !prefix) return null;
  if (difficulty === undefined || !Number.isInteger(difficulty) || difficulty < 0 || difficulty > 256) {
    return null;
  }

  const expiresAtMs = parsePowExpiresAt(data.expires_at ?? data.expiresAt);
  return expiresAtMs === undefined
    ? { challengeId, prefix, difficulty }
    : { challengeId, prefix, difficulty, expiresAtMs };
}

/** True when the SHA-256 digest has at least `difficulty` leading zero bits. */
export function meetsPowDifficulty(digest: Uint8Array, difficulty: number): boolean {
  if (!Number.isInteger(difficulty) || difficulty < 0 || difficulty > 256) return false;
  if (difficulty === 0) return true;
  if (digest.length < 32) return false;

  const fullBytes = difficulty >> 3;
  for (let index = 0; index < fullBytes; index += 1) {
    if (digest[index] !== 0) return false;
  }
  const remainingBits = difficulty & 7;
  if (remainingBits === 0) return true;
  const mask = (0xff << (8 - remainingBits)) & 0xff;
  return (digest[fullBytes] & mask) === 0;
}

function yieldToEventLoop(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

export async function solvePowNonce(input: {
  prefix: string;
  difficulty: number;
  timeoutMs?: number;
  expiresAtMs?: number;
}): Promise<PowSolveResult> {
  const prefix = typeof input.prefix === 'string' ? input.prefix : '';
  if (!prefix) return { success: false, error: '缺少 PoW prefix', attempts: 0 };
  const difficulty = input.difficulty;
  if (!Number.isInteger(difficulty) || difficulty < 0 || difficulty > 256) {
    return { success: false, error: 'PoW difficulty 无效', attempts: 0 };
  }

  const timeoutMs = input.timeoutMs ?? DEFAULT_POW_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return { success: false, error: 'PoW 求解超时', attempts: 0 };
  }

  const startedAt = Date.now();
  const budgetDeadline = startedAt + timeoutMs;
  const expiresAtMs = typeof input.expiresAtMs === 'number' && Number.isFinite(input.expiresAtMs)
    ? input.expiresAtMs
    : undefined;
  const deadline = expiresAtMs === undefined
    ? budgetDeadline
    : Math.min(budgetDeadline, expiresAtMs - POW_EXPIRY_SAFETY_MARGIN_MS);
  if (deadline <= startedAt) {
    return { success: false, error: 'PoW 挑战已过期', attempts: 0 };
  }

  const prefixBuffer = Buffer.from(prefix, 'utf8');
  let counter = 0;
  let attempts = 0;

  while (counter <= POW_MAX_NONCE) {
    if (Date.now() >= deadline) {
      return { success: false, error: 'PoW 求解超时', attempts };
    }
    const chunkEnd = Math.min(POW_MAX_NONCE + 1, counter + POW_SOLVE_CHUNK_SIZE);
    for (; counter < chunkEnd; counter += 1) {
      const nonce = counter.toString(16).padStart(8, '0');
      const digest = createHash('sha256').update(prefixBuffer).update(nonce, 'utf8').digest();
      attempts += 1;
      if (meetsPowDifficulty(digest, difficulty)) {
        return { success: true, nonce, attempts };
      }
      if (attempts % POW_DEADLINE_CHECK_INTERVAL === 0 && Date.now() >= deadline) {
        return { success: false, error: 'PoW 求解超时', attempts };
      }
    }
    await yieldToEventLoop();
  }

  return { success: false, error: 'PoW 未找到有效 nonce', attempts };
}
