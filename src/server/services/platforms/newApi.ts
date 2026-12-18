import { parseJsonSafe } from '../../shared/values.js';
import { parseFiniteNumber } from '../../shared/numbers.js';
import {
  BALANCE_TOTAL_TIMEOUT_MS,
  CHECKIN_RETRY_DELAYS_MS,
  describeErrorCause,
  isRetryableNetworkError,
  retryOnNetworkError,
} from '../../shared/networkRequest.js';
import { isAlreadyCheckedInMessage, isUnsupportedCheckinMessage } from '../alertRules.js';
import { config } from '../../config.js';
import { isTurnstileRequiredMessage, solveTurnstileToken } from '../turnstileSolver.js';
import {
  isPowExpiredMessage,
  isPowRequiredMessage,
  parsePowChallenge,
  solvePowNonce,
  type PowChallenge,
} from '../powSolver.js';
import type { RequestInit as UndiciRequestInit } from 'undici';
import {
  BasePlatformAdapter,
  selectApiTokenKey,
  type ApiTokenInfo,
  type BalanceInfo,
  type CheckinResult,
  type CreateApiTokenOptions,
  type LoginResult,
  type SiteAnnouncement,
  type TokenVerifyResult,
  type UserInfo,
} from './base.js';
import {
  fetchJsonWithShieldCookieRetry,
  isAliyunEsaBrowserChallenge,
  NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE,
  hasUsableSessionCookie,
} from './newApiShield.js';
import {
  buildEndpointModelContextLengthScope,
  extractContextLengthsFromPayload,
  setModelContextLengths,
} from '../modelContextLengthCache.js';

import {
  buildOneApiTokenPayload,
  fetchOneApiNotice,
  normalizeOneApiTokenKey,
  normalizeOneApiTokens,
  parseOneApiBalance,
  readOneApiGroupMapKeys,
  readOneApiTokenItems,
  resolveGroupFetchErrorMessage,
} from './oneApiProtocol.js';

const TOKEN_GROUP_FIELDS = ['group', 'group_name', 'token_group'] as const;
const MAX_USER_ID_PROBE_CANDIDATES = 8;
const MAX_POW_CHALLENGE_ATTEMPTS = 2;

type CheckinJsonRequest = (url: string, options?: UndiciRequestInit) => Promise<any>;

export class NewApiAdapter extends BasePlatformAdapter {
  override readonly supportsCheckin: boolean = true;
  readonly platformName: string = 'new-api';

  protected get checkinRetryDelaysMs(): readonly number[] {
    return CHECKIN_RETRY_DELAYS_MS;
  }

  protected get balanceTotalTimeoutMs(): number {
    return BALANCE_TOTAL_TIMEOUT_MS;
  }

  async detect(url: string): Promise<boolean> {
    try {
      const res = await this.fetchJson<any>(`${url}/api/status`);
      return res?.success === true && typeof res?.data?.system_name === 'string';
    } catch {
      return false;
    }
  }

  override async getSiteAnnouncements(baseUrl: string, _accessToken: string): Promise<SiteAnnouncement[]> {
    return fetchOneApiNotice(this.fetchJson.bind(this), baseUrl);
  }

  private tryDecodeUserId(token: string): number | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return null;
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
      if (typeof payload?.id === 'number') return payload.id;
      if (typeof payload?.sub === 'string' || typeof payload?.sub === 'number') {
        const n = Number.parseInt(String(payload.sub), 10);
        if (!Number.isNaN(n)) return n;
      }
    } catch {}
    return null;
  }

  private authHeaders(accessToken: string, userId?: number): Record<string, string> {
    const headers: Record<string, string> = { Authorization: `Bearer ${accessToken}` };
    this.appendUserIdCompatibilityHeaders(headers, userId);
    return headers;
  }

  private appendUserIdCompatibilityHeaders(headers: Record<string, string>, userId?: number | null): void {
    if (!userId) return;
    const value = String(userId);
    headers['New-API-User'] = value;
    headers['Veloera-User'] = value;
    headers['voapi-user'] = value;
    headers['User-id'] = value;
    headers['X-User-Id'] = value;
    headers['Rix-Api-User'] = value;
    headers['neo-api-user'] = value;
  }

  private buildCookieCandidates(token: string): string[] {
    const trimmed = token.trim();
    if (!trimmed) return [];

    const raw = trimmed.startsWith('Bearer ') ? trimmed.slice(7).trim() : trimmed;
    if (this.isCookieHeaderCredential(raw)) {
      return [raw];
    }

    return [`session=${raw}`, `token=${raw}`];
  }

  private isCookieHeaderCredential(token: string): boolean {
    return /(^|;\s*)(session|token|auth_token|access_token|jwt|jwt_token)=/i.test(token);
  }

  private decodeBase64BufferLoose(value: string): Buffer | null {
    if (!value) return null;
    try {
      return Buffer.from(value, 'base64');
    } catch {}
    try {
      const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
      return Buffer.from(normalized, 'base64');
    } catch {}
    return null;
  }

  private decodeGobSignedInt(encoded: Buffer): number | null {
    if (!encoded.length) return null;

    let unsigned = 0n;
    if (encoded[0] < 0x80) {
      unsigned = BigInt(encoded[0]);
    } else {
      const width = 0x100 - encoded[0];
      if (width <= 0 || encoded.length !== width + 1) return null;
      for (let i = 1; i < encoded.length; i += 1) {
        unsigned = (unsigned << 8n) | BigInt(encoded[i]);
      }
    }

    const signed = (unsigned & 1n) === 0n
      ? unsigned >> 1n
      : -((unsigned >> 1n) + 1n);
    if (signed <= 0n || signed > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    return Number(signed);
  }

  private extractGobFieldInts(payload: Buffer, fieldName: string): number[] {
    const ids: number[] = [];
    const push = (value: number | null) => {
      if (typeof value !== 'number' || Number.isNaN(value)) return;
      if (value <= 0 || value > 10_000_000) return;
      if (!ids.includes(value)) ids.push(value);
    };

    const marker = Buffer.concat([
      Buffer.from(fieldName, 'utf8'),
      Buffer.from([0x03]),
      Buffer.from('int', 'utf8'),
      Buffer.from([0x04]),
    ]);

    let start = 0;
    while (start < payload.length) {
      const position = payload.indexOf(marker, start);
      if (position < 0) break;

      const encodedLength = payload[position + marker.length];
      const delimiter = payload[position + marker.length + 1];
      if (typeof encodedLength === 'number' && delimiter === 0x00) {
        const byteLength = encodedLength - 1;
        const valueStart = position + marker.length + 2;
        const valueEnd = valueStart + byteLength;
        if (byteLength > 0 && valueEnd <= payload.length) {
          push(this.decodeGobSignedInt(payload.subarray(valueStart, valueEnd)));
        }
      }

      start = position + marker.length;
    }

    return ids;
  }

  private extractLikelyUserIds(token: string): number[] {
    const ids: number[] = [];
    const push = (value: unknown) => {
      const n = Number.parseInt(String(value), 10);
      if (Number.isNaN(n)) return;
      if (n <= 0 || n > 10_000_000) return;
      if (!ids.includes(n)) ids.push(n);
    };

    const raw = token.trim();
    if (!raw) return ids;

    const cookieCandidates = this.buildCookieCandidates(raw);
    const sessionValues = new Set<string>();
    for (const candidate of cookieCandidates) {
      const match = candidate.match(/(?:^|;\s*)session=([^;]+)/i);
      if (match?.[1]) sessionValues.add(match[1].trim());
    }

    if (!raw.includes('=')) {
      sessionValues.add(raw.startsWith('Bearer ') ? raw.slice(7).trim() : raw);
    }

    for (const sessionValue of sessionValues) {
      const decodedBuffer = this.decodeBase64BufferLoose(sessionValue);
      if (!decodedBuffer) continue;

      const decoded = decodedBuffer.toString('utf8');

      const payloadCandidates: string[] = [decoded];
      const payloadBuffers: Buffer[] = [decodedBuffer];
      const parts = decoded.split('|');
      if (parts.length >= 2) {
        const middlePayloadBuffer = this.decodeBase64BufferLoose(parts[1]);
        if (middlePayloadBuffer) {
          payloadCandidates.push(middlePayloadBuffer.toString('utf8'));
          payloadBuffers.push(middlePayloadBuffer);
        }
      }

      for (const payload of payloadCandidates) {
        for (const m of payload.matchAll(/_(\d{4,8})(?!\d)/g)) {
          push(m[1]);
        }
        for (const m of payload.matchAll(/(?:user(?:name)?|uid|id)[^\d]{0,16}(\d{4,8})(?!\d)/gi)) {
          push(m[1]);
        }
      }

      for (const payload of payloadBuffers) {
        for (const value of this.extractGobFieldInts(payload, 'id')) {
          push(value);
        }
      }
    }

    return ids;
  }

  private buildUserIdProbeCandidates(token: string): number[] {
    const candidates: number[] = [];
    const push = (value: number | null) => {
      if (typeof value !== 'number' || Number.isNaN(value) || value <= 0) return;
      if (!candidates.includes(value)) candidates.push(value);
    };

    push(this.tryDecodeUserId(token));
    for (const guessed of this.extractLikelyUserIds(token)) {
      push(guessed);
    }
    for (const id of [8899, 11494, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 15, 20, 50, 100]) {
      push(id);
    }

    return candidates.slice(0, MAX_USER_ID_PROBE_CANDIDATES);
  }

  private parseGroupKeys(payload: any): string[] {
    if (payload && typeof payload === 'object' && payload?.success === false) {
      return [];
    }

    const source = payload?.data ?? payload;
    if (Array.isArray(source)) {
      return source
        .map((item) => String(item || '').trim())
        .filter(Boolean);
    }

    if (source && typeof source === 'object') {
      return readOneApiGroupMapKeys(source);
    }

    return [];
  }

  private parseUserInfo(data: any): UserInfo {
    return {
      username: data?.username || data?.display_name || '',
      displayName: data?.display_name,
      email: data?.email,
      role: data?.role,
    };
  }

  private extractLoginAccessToken(payload: any): string | null {
    const candidates: unknown[] = [
      payload?.data,
      payload?.token,
      payload?.accessToken,
      payload?.access_token,
      payload?.data?.token,
      payload?.data?.accessToken,
      payload?.data?.access_token,
    ];
    for (const candidate of candidates) {
      if (typeof candidate !== 'string') continue;
      const token = candidate.trim();
      if (token) return token;
    }
    return null;
  }

  private extractHtmlErrorSummary(payloadRaw: string): string | null {
    const text = payloadRaw.trim();
    if (!text || !/<html|<!doctype/i.test(text)) return null;

    const titleMatch = text.match(/<title>\s*([^<]+?)\s*<\/title>/i);
    let title = titleMatch?.[1]?.trim() || '';
    if (title.includes('|')) {
      title = title.split('|')[0]?.trim() || title;
    }
    if (!title && /cloudflare tunnel error/i.test(text)) {
      title = 'Cloudflare Tunnel error';
    }
    if (!title) return null;

    const codeMatch = text.match(/<span[^>]*>\s*Error\s*<\/span>\s*<span[^>]*>\s*(\d{3,4})\s*<\/span>/i)
      || text.match(/\bError\s*(\d{3,4})\b/i);
    const code = codeMatch?.[1];
    return code ? `${title} (Error ${code})` : title;
  }

  private formatRequestErrorMessage(err: unknown): string | null {
    if (err instanceof Error && isAliyunEsaBrowserChallenge(err.message)) {
      return NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE;
    }
    const raw = typeof (err as { message?: unknown })?.message === 'string'
      ? (err as { message: string }).message.trim()
      : '';
    if (!raw) return null;

    const causeSuffix = describeErrorCause(err);
    const withCause = (message: string) => {
      if (!causeSuffix || message.includes(`(${causeSuffix})`)) return message;
      return `${message} (${causeSuffix})`;
    };

    const httpMatch = raw.match(/^(HTTP\s+\d+):\s*([\s\S]+)$/);
    if (!httpMatch) return withCause(raw);

    const [, prefix, payloadRaw] = httpMatch;
    const payload = parseJsonSafe<any>(payloadRaw);
    const bodyMessage = this.extractResponseMessage(payload);
    if (bodyMessage) return withCause(`${prefix}: ${bodyMessage}`);
    const htmlSummary = this.extractHtmlErrorSummary(payloadRaw);
    if (htmlSummary) return withCause(`${prefix}: ${htmlSummary}`);
    return withCause(raw);
  }

  private isUserIdHeaderRequiredMessage(message?: string | null): boolean {
    if (!message) return false;
    const text = message.toLowerCase();
    return (
      text.includes('new-api-user') ||
      text.includes('new api user') ||
      text.includes('x-user-id') ||
      text.includes('veloera-user') ||
      text.includes('user-id') ||
      text.includes('user id') ||
      text.includes('missing user') ||
      text.includes('用户id') ||
      text.includes('用户 id')
    );
  }

  private fetchCheckinJsonWithRetry<T>(request: () => Promise<T>): Promise<T> {
    return retryOnNetworkError(request, { retryDelaysMs: this.checkinRetryDelaysMs });
  }

  private extractResponseMessage(payload: any): string {
    if (typeof payload?.message === 'string' && payload.message.trim()) {
      return payload.message.trim();
    }
    if (typeof payload?.error?.message === 'string' && payload.error.message.trim()) {
      return payload.error.message.trim();
    }
    if (typeof payload?.msg === 'string' && payload.msg.trim()) {
      return payload.msg.trim();
    }
    return '';
  }

  private isHtmlJsonParseErrorMessage(message?: string | null): boolean {
    if (!message) return false;
    const text = message.toLowerCase();
    return (
      text.includes("unexpected token '<'")
      || (text.includes('not valid json') && (text.includes('<html') || text.includes('<script')))
    );
  }

  private shouldFallbackToCookieCheckin(message?: string | null): boolean {
    if (!message) return true;
    const text = message.toLowerCase();
    return (
      text.includes('unexpected token') ||
      text.includes('not valid json') ||
      text.includes('<html') ||
      text.includes('new-api-user') ||
      text.includes('access token') ||
      text.includes('unauthorized') ||
      text.includes('forbidden') ||
      text.includes('not login') ||
      text.includes('not logged') ||
      text.includes('invalid url (post /api/user/checkin)') ||
      (text.includes('http 404') && text.includes('/api/user/checkin')) ||
      text.includes('未登录') ||
      text.includes('未提供')
    );
  }

  private isCookieSessionFailureMessage(message?: string | null): boolean {
    if (!message) return false;
    const text = message.toLowerCase();
    return (
      text.includes('access token') ||
      text.includes('unauthorized') ||
      text.includes('forbidden') ||
      text.includes('new-api-user') ||
      text.includes('user id') ||
      text.includes('invalid token') ||
      text.includes('expired') ||
      text.includes('无权') ||
      text.includes('未登录') ||
      text.includes('未提供') ||
      text.includes('未授权') ||
      text.includes('not login') ||
      text.includes('not logged')
    );
  }

  private shouldPreferCheckinFailureMessage(
    currentMessage: string | undefined,
    nextMessage: string | null | undefined,
  ): boolean {
    const next = typeof nextMessage === 'string' ? nextMessage.trim() : '';
    if (!next) return false;
    if (!currentMessage) return true;

    if (this.isHtmlJsonParseErrorMessage(currentMessage) && !this.isHtmlJsonParseErrorMessage(next)) {
      return true;
    }

    const currentLooksLikeMissingEndpoint =
      isUnsupportedCheckinMessage(currentMessage)
      || /^HTTP\s+404:/i.test(currentMessage);
    if (currentLooksLikeMissingEndpoint && this.isCookieSessionFailureMessage(next)) {
      return true;
    }

    return false;
  }

  private async detectCookieSessionFailureMessage(
    baseUrl: string,
    accessToken: string,
    candidateUserIds: Array<number | null | undefined>,
    signal?: AbortSignal,
  ): Promise<string | null> {
    let failureMessage: string | null = null;
    const rememberFailure = (message: string) => {
      if (failureMessage) return;
      const text = message.trim();
      if (!this.isCookieSessionFailureMessage(text)) return;
      failureMessage = text;
    };

    const uniqueCandidateUserIds = Array.from(new Set(
      candidateUserIds.filter((value): value is number => typeof value === 'number' && value > 0),
    ));

    if (uniqueCandidateUserIds.length === 0) {
      await this.fetchUserSelfByCookie(baseUrl, accessToken, undefined, rememberFailure, signal);
      return failureMessage;
    }

    for (const userId of uniqueCandidateUserIds) {
      await this.fetchUserSelfByCookie(baseUrl, accessToken, userId, rememberFailure, signal);
      if (failureMessage) {
        return failureMessage;
      }
    }

    return failureMessage;
  }

  private async fetchJsonRaw<T>(url: string, options?: UndiciRequestInit): Promise<T | null> {
    const result = await fetchJsonWithShieldCookieRetry<T>(url, options);
    return result.data;
  }

  private async fetchUserSelfByCookie(
    baseUrl: string,
    token: string,
    platformUserId?: number,
    onFailureMessage?: (message: string) => void,
    signal?: AbortSignal,
  ): Promise<any | null> {
    for (const cookie of this.buildCookieCandidates(token)) {
      if (signal?.aborted) return null;
      try {
        const headers: Record<string, string> = { Cookie: cookie };
        this.appendUserIdCompatibilityHeaders(headers, platformUserId);
        const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
          headers,
          ...(signal ? { signal } : {}),
        });
        if (res?.success && res?.data) return res;
        if (typeof res?.message === 'string' && res.message.trim()) {
          onFailureMessage?.(res.message.trim());
        }
      } catch (err) {
        if (isRetryableNetworkError(err) || signal?.aborted) {
          const parsed = this.formatRequestErrorMessage(err);
          if (parsed) onFailureMessage?.(parsed);
          break;
        }
      }
    }
    return null;
  }

  private async probeUserIdByCookie(baseUrl: string, token: string, signal?: AbortSignal): Promise<number | null> {
    const candidates = this.buildUserIdProbeCandidates(token);
    for (const cookie of this.buildCookieCandidates(token)) {
      for (const id of candidates) {
        if (signal?.aborted) return null;
        try {
          const headers: Record<string, string> = { Cookie: cookie };
          this.appendUserIdCompatibilityHeaders(headers, id);
          const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
            headers,
            ...(signal ? { signal } : {}),
          });
          if (res?.success && res?.data) return id;
        } catch (err) {
          if (isRetryableNetworkError(err) || signal?.aborted) return null;
        }
      }
    }
    return null;
  }

  private async probeAlternateUserIdByCookie(
    baseUrl: string,
    token: string,
    currentUserId?: number | null,
    signal?: AbortSignal,
  ): Promise<number | null> {
    const probed = await this.probeUserIdByCookie(baseUrl, token, signal);
    if (!probed) return null;
    if (typeof currentUserId === 'number' && currentUserId > 0 && probed === currentUserId) {
      return null;
    }
    return probed;
  }

  private async getApiTokensByCookie(
    baseUrl: string,
    token: string,
    userId?: number | null,
    signal?: AbortSignal,
  ): Promise<ApiTokenInfo[]> {
    for (const cookie of this.buildCookieCandidates(token)) {
      if (signal?.aborted) return [];
      try {
        const headers: Record<string, string> = { Cookie: cookie };
        this.appendUserIdCompatibilityHeaders(headers, userId);
        const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/token/?p=0&size=100`, {
          headers,
          ...(signal ? { signal } : {}),
        });
        const normalized = normalizeOneApiTokens(readOneApiTokenItems(res) ?? [], TOKEN_GROUP_FIELDS);
        if (normalized.length > 0) return normalized;
      } catch (err) {
        if (isRetryableNetworkError(err) || signal?.aborted) break;
      }
    }
    return [];
  }

  private async getSessionModelsByCookie(
    baseUrl: string,
    token: string,
    userId?: number | null,
    signal?: AbortSignal,
  ): Promise<string[]> {
    for (const cookie of this.buildCookieCandidates(token)) {
      if (signal?.aborted) return [];
      try {
        const headers: Record<string, string> = { Cookie: cookie };
        this.appendUserIdCompatibilityHeaders(headers, userId);
        const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/models`, {
          headers,
          ...(signal ? { signal } : {}),
        });
        if (Array.isArray(res?.data) && res.data.length > 0) return res.data.filter(Boolean);
        if (res?.data && typeof res.data === 'object') {
          const keys = Object.keys(res.data).filter(Boolean);
          if (keys.length > 0) return keys;
        }
      } catch (err) {
        if (isRetryableNetworkError(err) || signal?.aborted) break;
      }
    }
    return [];
  }

  private extractOpenAiModels(payload: any, sourceScope: string): string[] {
    if (!Array.isArray(payload?.data)) return [];
    const contextLengths = extractContextLengthsFromPayload(payload);
    setModelContextLengths(contextLengths, sourceScope);
    return payload.data.map((m: any) => m?.id).filter(Boolean);
  }

  private async getOpenAiModelsViaShieldCookie(
    baseUrl: string,
    token: string,
    sourceScope: string,
  ): Promise<string[]> {
    for (const cookie of this.buildCookieCandidates(token)) {
      try {
        const { data } = await fetchJsonWithShieldCookieRetry<any>(`${baseUrl}/v1/models`, {
          headers: {
            Authorization: `Bearer ${token}`,
            Cookie: cookie,
          },
        });
        const models = this.extractOpenAiModels(data, sourceScope);
        if (models.length > 0) return models;
      } catch {}
    }
    return [];
  }

  private async getOpenAiModels(baseUrl: string, token: string, contextSourceScope?: string): Promise<string[]> {
    const sourceScope = contextSourceScope || buildEndpointModelContextLengthScope(baseUrl);
    const shouldTryShieldCookie = this.platformName === 'anyrouter' || token.includes('=');
    if (shouldTryShieldCookie) {
      const shieldModels = await this.getOpenAiModelsViaShieldCookie(baseUrl, token, sourceScope);
      if (shieldModels.length > 0) return shieldModels;
    }

    try {
      const res = await this.fetchJson<any>(`${baseUrl}/v1/models`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      return this.extractOpenAiModels(res, sourceScope);
    } catch {
      return [];
    }
  }

  private async discoverUserId(baseUrl: string, accessToken: string, signal?: AbortSignal): Promise<number | null> {
    const jwtId = this.tryDecodeUserId(accessToken);
    if (jwtId) {
      try {
        const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
          headers: this.authHeaders(accessToken, jwtId),
          ...(signal ? { signal } : {}),
        });
        if (res?.success && res?.data) return jwtId;
      } catch (err) {
        if (isRetryableNetworkError(err) || signal?.aborted) return null;
      }
    }

    try {
      const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
        headers: { Authorization: `Bearer ${accessToken}` },
        ...(signal ? { signal } : {}),
      });
      if (res?.success && res?.data?.id) return res.data.id;
    } catch (err) {
      if (isRetryableNetworkError(err) || signal?.aborted) return null;
    }

    const cookieRes = await this.fetchUserSelfByCookie(baseUrl, accessToken, undefined, undefined, signal);
    if (cookieRes?.success && cookieRes?.data?.id) return cookieRes.data.id;

    const cookieId = await this.probeUserIdByCookie(baseUrl, accessToken, signal);
    if (cookieId) return cookieId;

    return null;
  }

  override async getUserInfo(baseUrl: string, accessToken: string, platformUserId?: number): Promise<UserInfo | null> {
    try {
      const directRes = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (directRes?.success && directRes?.data) {
        return this.parseUserInfo(directRes.data);
      }
    } catch {}

    const cookieRes = await this.fetchUserSelfByCookie(baseUrl, accessToken, platformUserId);
    if (cookieRes?.success && cookieRes?.data) {
      return this.parseUserInfo(cookieRes.data);
    }

    const fallbackUserId = await this.probeAlternateUserIdByCookie(baseUrl, accessToken, platformUserId);
    if (fallbackUserId) {
      const cookieRetry = await this.fetchUserSelfByCookie(baseUrl, accessToken, fallbackUserId);
      if (cookieRetry?.success && cookieRetry?.data) {
        return this.parseUserInfo(cookieRetry.data);
      }
    }

    return null;
  }

  override async login(
    baseUrl: string,
    username: string,
    password: string,
  ): Promise<LoginResult> {
    try {
      const { data: res, cookieHeader } = await fetchJsonWithShieldCookieRetry<any>(`${baseUrl}/api/user/login`, {
        method: 'POST',
        body: JSON.stringify({ username, password }),
        headers: {
          'X-Requested-With': 'XMLHttpRequest',
        },
      });
      if (!res) {
        return { success: false, message: 'shield challenge blocked login' };
      }

      const accessToken = this.extractLoginAccessToken(res);
      const platformUserId = this.extractLoginUserId(res);
      if (res?.success && accessToken) {
        return {
          success: true,
          accessToken,
          username,
          platformUserId,
        };
      }
      if (res?.success && hasUsableSessionCookie(cookieHeader)) {
        return {
          success: true,
          accessToken: cookieHeader,
          username,
          platformUserId,
        };
      }

      return {
        success: false,
        message: this.extractResponseMessage(res) || '登录失败：未获取到可用会话凭据，请改用 Cookie/Token 导入',
      };
    } catch (err: any) {
      return {
        success: false,
        message: this.formatRequestErrorMessage(err) || err?.message || '登录请求失败',
      };
    }
  }

  private async buildVerifiedSession(
    baseUrl: string,
    token: string,
    payload: any,
    userId: number | null,
  ): Promise<TokenVerifyResult> {
    return {
      tokenType: 'session',
      platformUserId: this.extractLoginUserId(payload),
      userInfo: this.parseUserInfo(payload.data),
      balance: parseFiniteNumber(payload.data.quota) === undefined
        ? null
        : parseOneApiBalance(payload.data, 500_000, 'remaining'),
      apiToken: await this.getApiTokenWithUser(baseUrl, token, userId),
    };
  }

  override async verifyToken(baseUrl: string, token: string, platformUserId?: number): Promise<TokenVerifyResult> {
    const openAiModels = await this.getOpenAiModels(baseUrl, token);
    if (openAiModels.length > 0) {
      return { tokenType: 'apikey', models: openAiModels };
    }

    try {
      const directRes = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (directRes?.success && directRes?.data) {
        return await this.buildVerifiedSession(baseUrl, token, directRes, directRes.data.id);
      }

      if (directRes?.message?.includes('New-Api-User')) {
        const userId = platformUserId || await this.probeUserId(baseUrl, token);
        if (userId) {
          const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
            headers: this.authHeaders(token, userId),
          });
          if (res?.success && res?.data) {
            return await this.buildVerifiedSession(baseUrl, token, res, userId);
          }
          if (
            platformUserId &&
            typeof res?.message === 'string' &&
            /娑撳秴灏柊宄緈ismatch/i.test(res.message)
          ) {
            return { tokenType: 'unknown' };
          }
        }
      }
    } catch {}

    const cookieRes = await this.fetchUserSelfByCookie(baseUrl, token, platformUserId);
    if (cookieRes?.success && cookieRes?.data) {
      return this.buildVerifiedSession(baseUrl, token, cookieRes, cookieRes.data.id);
    }

    const cookieUserId = await this.probeAlternateUserIdByCookie(baseUrl, token, platformUserId);
    if (cookieUserId) {
      const cookieRetry = await this.fetchUserSelfByCookie(baseUrl, token, cookieUserId);
      if (cookieRetry?.success && cookieRetry?.data) {
        return this.buildVerifiedSession(baseUrl, token, cookieRetry, cookieUserId);
      }
    }

    return { tokenType: 'unknown' };
  }

  private async probeUserId(baseUrl: string, accessToken: string): Promise<number | null> {
    const jwtId = this.tryDecodeUserId(accessToken);
    if (jwtId) {
      const valid = await this.testUserId(baseUrl, accessToken, jwtId);
      if (valid) return jwtId;
    }

    for (const id of this.buildUserIdProbeCandidates(accessToken)) {
      if (id === jwtId) continue;
      if (await this.testUserId(baseUrl, accessToken, id)) return id;
    }

    return null;
  }

  private async testUserId(baseUrl: string, accessToken: string, userId: number): Promise<boolean> {
    try {
      const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
        headers: this.authHeaders(accessToken, userId),
      });
      return res?.success === true && !!res?.data;
    } catch {
      return false;
    }
  }

  private async fetchTurnstileSiteKey(baseUrl: string): Promise<string> {
    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/status`);
      return String(res?.data?.turnstile_site_key ?? '').trim();
    } catch {
      return '';
    }
  }

  private async solveTurnstileForCheckin(baseUrl: string): Promise<string | null> {
    const solverUrl = config.turnstileSolverUrl.trim();
    if (!solverUrl) return null;
    // The site's own /api/status key wins: a global TURNSTILE_SITE_KEY only
    // belongs to one site, and Turnstile rejects a foreign key with 110200.
    let siteKey = await this.fetchTurnstileSiteKey(baseUrl);
    if (!siteKey) siteKey = config.turnstileSiteKey.trim();
    if (!siteKey) return null;

    const solved = await solveTurnstileToken({
      siteUrl: baseUrl,
      siteKey,
      solverUrl,
      apiKey: config.turnstileSolverApiKey,
    });
    if (!solved.success) {
      console.warn(`[turnstile] ${baseUrl} solver 失败：${solved.error}`);
      return null;
    }
    return solved.token;
  }

  private buildCheckinUrl(
    baseUrl: string,
    params: { turnstile?: string; powChallenge?: string; powNonce?: string },
  ): string {
    const query: string[] = [];
    if (params.turnstile) query.push(`turnstile=${encodeURIComponent(params.turnstile)}`);
    if (params.powChallenge) query.push(`pow_challenge=${encodeURIComponent(params.powChallenge)}`);
    if (params.powNonce) query.push(`pow_nonce=${encodeURIComponent(params.powNonce)}`);
    return query.length > 0
      ? `${baseUrl}/api/user/checkin?${query.join('&')}`
      : `${baseUrl}/api/user/checkin`;
  }

  private async fetchPowChallenge(
    baseUrl: string,
    headers: Record<string, string>,
    request: CheckinJsonRequest = (url, options) => this.fetchJson<any>(url, options),
  ): Promise<{ challenge: PowChallenge } | { error: string }> {
    try {
      const res = await request(`${baseUrl}/api/user/pow/challenge?action=checkin`, { headers });
      if (!res) return { error: 'PoW 挑战获取失败：站点未返回有效响应' };
      if (res.success === false) {
        const message = this.extractResponseMessage(res);
        return { error: `PoW 挑战获取失败：${message || '站点拒绝发放挑战'}` };
      }
      const challenge = parsePowChallenge(res);
      if (!challenge) return { error: 'PoW 挑战响应无效' };
      return { challenge };
    } catch (err) {
      const message = this.formatRequestErrorMessage(err) || '请求失败';
      return { error: `PoW 挑战获取失败：${message}` };
    }
  }

  private async solvePowChallenge(
    baseUrl: string,
    headers: Record<string, string>,
    request: CheckinJsonRequest,
  ): Promise<{ challenge: PowChallenge; nonce: string } | { error: string }> {
    const fetched = await this.fetchPowChallenge(baseUrl, headers, request);
    if ('error' in fetched) return fetched;
    const solved = await solvePowNonce({
      prefix: fetched.challenge.prefix,
      difficulty: fetched.challenge.difficulty,
      expiresAtMs: fetched.challenge.expiresAtMs,
      timeoutMs: config.checkinPowTimeoutMs,
    });
    if (!solved.success) return { error: solved.error };
    return { challenge: fetched.challenge, nonce: solved.nonce };
  }

  private async tryPowCheckin(
    baseUrl: string,
    headers: Record<string, string>,
    options?: { turnstileToken?: string; request?: CheckinJsonRequest },
  ): Promise<CheckinResult | null> {
    if (!config.checkinPowEnabled) return null;
    const request: CheckinJsonRequest = options?.request
      ?? ((url, init) => this.fetchJson<any>(url, init));
    let turnstileToken = (options?.turnstileToken || '').trim();
    let turnstileSolveAttempted = false;

    for (let attempt = 1; attempt <= MAX_POW_CHALLENGE_ATTEMPTS; attempt += 1) {
      const solved = await this.solvePowChallenge(baseUrl, headers, request);
      if ('error' in solved) {
        return { success: false, message: solved.error };
      }

      const url = this.buildCheckinUrl(baseUrl, {
        turnstile: turnstileToken || undefined,
        powChallenge: solved.challenge.challengeId,
        powNonce: solved.nonce,
      });

      let success = false;
      let reward: string | undefined;
      let message = '';
      try {
        const res = await this.fetchCheckinJsonWithRetry(() => request(url, { method: 'POST', headers }));
        if (res?.success) {
          success = true;
          message = typeof res.message === 'string' && res.message.trim()
            ? res.message.trim()
            : 'checkin success';
          reward = res.data?.reward?.toString() ?? res.data?.quota_awarded?.toString();
        } else {
          message = this.extractResponseMessage(res) || 'checkin failed';
        }
      } catch (err) {
        message = this.formatRequestErrorMessage(err) || 'checkin request failed';
      }

      if (success) {
        return { success: true, message, reward };
      }
      if (isAlreadyCheckedInMessage(message)) {
        return { success: false, message };
      }

      if (isTurnstileRequiredMessage(message)) {
        if (turnstileSolveAttempted || attempt >= MAX_POW_CHALLENGE_ATTEMPTS) {
          return { success: false, message: `PoW 签到需要 Turnstile 验证：${message}` };
        }
        const token = await this.solveTurnstileForCheckin(baseUrl);
        if (!token) {
          return { success: false, message: `PoW 签到需要 Turnstile 验证：${message}` };
        }
        turnstileToken = token;
        turnstileSolveAttempted = true;
        continue;
      }

      if (
        (isPowRequiredMessage(message) || isPowExpiredMessage(message))
        && attempt < MAX_POW_CHALLENGE_ATTEMPTS
      ) {
        continue;
      }

      return { success: false, message: `PoW 签到失败：${message}` };
    }

    return { success: false, message: 'PoW 签到失败' };
  }

  private async tryTurnstileCheckin(baseUrl: string, headers: Record<string, string>): Promise<CheckinResult | null> {
    const token = await this.solveTurnstileForCheckin(baseUrl);
    if (!token) return null;

    try {
      const res = await this.fetchJson<any>(
        this.buildCheckinUrl(baseUrl, { turnstile: token }),
        { method: 'POST', headers },
      );
      if (res?.success) {
        return {
          success: true,
          message: res.message || 'checkin success',
          reward: res.data?.reward?.toString() ?? res.data?.quota_awarded?.toString(),
        };
      }
      const message = this.extractResponseMessage(res);
      if (message && isPowRequiredMessage(message) && config.checkinPowEnabled) {
        return await this.tryPowCheckin(baseUrl, headers, { turnstileToken: token });
      }
      return message ? { success: false, message } : null;
    } catch (err) {
      const message = this.formatRequestErrorMessage(err);
      if (message && isPowRequiredMessage(message) && config.checkinPowEnabled) {
        return await this.tryPowCheckin(baseUrl, headers, { turnstileToken: token });
      }
      return null;
    }
  }

  async checkin(baseUrl: string, accessToken: string, platformUserId?: number): Promise<CheckinResult> {
    const resolvedUserId = platformUserId || await this.discoverUserId(baseUrl, accessToken);
    let firstFailureMessage: string | undefined;
    let shouldProbeUserId = false;
    const rememberFailure = (message?: string | null) => {
      if (this.isUserIdHeaderRequiredMessage(message)) {
        shouldProbeUserId = true;
      }
      if (this.shouldPreferCheckinFailureMessage(firstFailureMessage, message)) {
        firstFailureMessage = String(message).trim();
      }
    };

    const rawCredential = normalizeOneApiTokenKey(accessToken);
    if (!this.isCookieHeaderCredential(rawCredential)) {
      const headers = this.authHeaders(accessToken, resolvedUserId || undefined);
      try {
        const res = await this.fetchCheckinJsonWithRetry(() => this.fetchJson<any>(`${baseUrl}/api/user/checkin`, {
          method: 'POST',
          headers,
        }));
        if (res?.success) {
          return { success: true, message: res.message || 'checkin success', reward: res.data?.reward?.toString() };
        }
        const directMessage = this.extractResponseMessage(res);
        if (isAlreadyCheckedInMessage(directMessage)) {
          return { success: false, message: directMessage };
        }
        rememberFailure(directMessage);
        if (isTurnstileRequiredMessage(directMessage) && config.turnstileSolverUrl) {
          const turnstileResult = await this.tryTurnstileCheckin(baseUrl, headers);
          if (turnstileResult) return turnstileResult;
        }
        if (isPowRequiredMessage(directMessage) && config.checkinPowEnabled) {
          const powResult = await this.tryPowCheckin(baseUrl, headers);
          if (powResult) return powResult;
        }
      } catch (err) {
        const parsed = this.formatRequestErrorMessage(err);
        rememberFailure(parsed);
        if (isPowRequiredMessage(parsed) && config.checkinPowEnabled) {
          const powResult = await this.tryPowCheckin(baseUrl, headers);
          if (powResult) return powResult;
        }
      }
    }

    if (firstFailureMessage && firstFailureMessage !== NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE && !this.shouldFallbackToCookieCheckin(firstFailureMessage)) {
      return { success: false, message: firstFailureMessage };
    }

    const tryCookieCheckin = async (cookieUserId?: number | null): Promise<CheckinResult | null> => {
      cookieLoop: for (const cookie of this.buildCookieCandidates(accessToken)) {
        try {
          const headers: Record<string, string> = {
            Cookie: cookie,
            'X-Requested-With': 'XMLHttpRequest',
          };
          this.appendUserIdCompatibilityHeaders(headers, cookieUserId);
          const signInRes = await this.fetchCheckinJsonWithRetry(() => this.fetchJsonRaw<any>(`${baseUrl}/api/user/sign_in`, {
            method: 'POST',
            body: '{}',
            headers,
          }));
          if (signInRes?.success) {
            return {
              success: true,
              message: signInRes.message || 'checked in',
              reward: signInRes.data?.reward?.toString(),
            };
          }
          const signInMessage = this.extractResponseMessage(signInRes);
          if (isAlreadyCheckedInMessage(signInMessage)) {
            return { success: false, message: signInMessage };
          }
          rememberFailure(signInMessage);
        } catch (err) {
          const parsed = this.formatRequestErrorMessage(err);
          rememberFailure(parsed);
          if (isRetryableNetworkError(err)) break cookieLoop;
        }

        try {
          const headers: Record<string, string> = { Cookie: cookie };
          this.appendUserIdCompatibilityHeaders(headers, cookieUserId);
          const res = await this.fetchCheckinJsonWithRetry(() => this.fetchJsonRaw<any>(`${baseUrl}/api/user/checkin`, {
            method: 'POST',
            headers,
          }));
          if (res?.success) {
            return { success: true, message: res.message || 'checkin success', reward: res.data?.reward?.toString() };
          }
          const cookieMessage = this.extractResponseMessage(res);
          if (isAlreadyCheckedInMessage(cookieMessage)) {
            return { success: false, message: cookieMessage };
          }
          rememberFailure(cookieMessage);
          if (isPowRequiredMessage(cookieMessage) && config.checkinPowEnabled) {
            const powResult = await this.tryPowCheckin(baseUrl, headers, {
              request: (url, options) => this.fetchJsonRaw<any>(url, options),
            });
            if (powResult) return powResult;
          }
        } catch (err) {
          const parsed = this.formatRequestErrorMessage(err);
          rememberFailure(parsed);
          if (isRetryableNetworkError(err)) break cookieLoop;
        }
      }

      return null;
    };

    const initialCookieResult = await tryCookieCheckin(resolvedUserId);
    if (initialCookieResult) return initialCookieResult;

    const alternateCookieUserId = shouldProbeUserId
      ? await this.probeAlternateUserIdByCookie(baseUrl, accessToken, resolvedUserId)
      : null;
    if (alternateCookieUserId) {
      const retriedCookieResult = await tryCookieCheckin(alternateCookieUserId);
      if (retriedCookieResult) return retriedCookieResult;
    }

    if (isUnsupportedCheckinMessage(firstFailureMessage)) {
      const cookieSessionFailureMessage = await this.detectCookieSessionFailureMessage(
        baseUrl,
        accessToken,
        [resolvedUserId, alternateCookieUserId],
      );
      if (cookieSessionFailureMessage) {
        return { success: false, message: cookieSessionFailureMessage };
      }
    }

    return { success: false, message: firstFailureMessage || 'checkin failed' };
  }

  async getBalance(baseUrl: string, accessToken: string, platformUserId?: number): Promise<BalanceInfo> {
    const balanceSignal = AbortSignal.timeout(this.balanceTotalTimeoutMs);
    const resolvedUserId = platformUserId || await this.discoverUserId(baseUrl, accessToken, balanceSignal);
    let failureMessage: string | null = null;
    let shouldProbeUserId = false;
    const rememberFailure = (message?: string | null) => {
      const text = typeof message === 'string' ? message.trim() : '';
      if (!text) return;
      if (this.isUserIdHeaderRequiredMessage(text)) {
        shouldProbeUserId = true;
      }
      if (!failureMessage) {
        failureMessage = text;
        return;
      }
      if (this.isHtmlJsonParseErrorMessage(failureMessage) && !this.isHtmlJsonParseErrorMessage(text)) {
        failureMessage = text;
      }
    };

    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/user/self`, {
        headers: this.authHeaders(accessToken, resolvedUserId || undefined),
        signal: balanceSignal,
      });
      if (res?.success && res?.data) {
        return parseOneApiBalance(res.data, 500_000, 'remaining');
      }
      rememberFailure(typeof res?.message === 'string' ? res.message : null);
    } catch (err) {
      const parsed = this.formatRequestErrorMessage(err);
      rememberFailure(parsed);
      // 同一站点走 cookie 探测不会绕开网络超时，直接返回避免串行放大成几十次请求。
      if (isRetryableNetworkError(err) || balanceSignal.aborted) {
        throw new Error(failureMessage || parsed || 'failed to fetch balance');
      }
    }

    const cookieRes = await this.fetchUserSelfByCookie(
      baseUrl,
      accessToken,
      resolvedUserId || undefined,
      rememberFailure,
      balanceSignal,
    );
    if (cookieRes?.success && cookieRes?.data) {
      return parseOneApiBalance(cookieRes.data, 500_000, 'remaining');
    }

    if (shouldProbeUserId && !balanceSignal.aborted) {
      const cookieUserId = await this.probeAlternateUserIdByCookie(
        baseUrl,
        accessToken,
        resolvedUserId,
        balanceSignal,
      );
      if (cookieUserId) {
        const cookieRetry = await this.fetchUserSelfByCookie(
          baseUrl,
          accessToken,
          cookieUserId,
          rememberFailure,
          balanceSignal,
        );
        if (cookieRetry?.success && cookieRetry?.data) {
          return parseOneApiBalance(cookieRetry.data, 500_000, 'remaining');
        }
      }
    }

    throw new Error(failureMessage || 'failed to fetch balance');
  }

  async getModels(
    baseUrl: string,
    token: string,
    platformUserId?: number,
    contextSourceScope?: string,
  ): Promise<string[]> {
    const openAiModels = await this.getOpenAiModels(baseUrl, token, contextSourceScope);
    if (openAiModels.length > 0) return openAiModels;

    const userId = platformUserId || await this.discoverUserId(baseUrl, token);
    if (userId) {
      try {
        const res = await this.fetchJson<any>(`${baseUrl}/api/user/models`, {
          headers: this.authHeaders(token, userId),
        });
        if (Array.isArray(res?.data)) {
          return res.data.filter(Boolean);
        }
        if (res?.data && typeof res.data === 'object') {
          return Object.keys(res.data).filter(Boolean);
        }
      } catch {}
    }

    const cookieModels = await this.getSessionModelsByCookie(baseUrl, token, userId || platformUserId);
    if (cookieModels.length > 0) return cookieModels;

    const alternateCookieUserId = await this.probeAlternateUserIdByCookie(baseUrl, token, userId || platformUserId);
    if (alternateCookieUserId) {
      const fallbackModels = await this.getSessionModelsByCookie(baseUrl, token, alternateCookieUserId);
      if (fallbackModels.length > 0) return fallbackModels;
    }

    return [];
  }

  async getApiToken(baseUrl: string, accessToken: string, platformUserId?: number): Promise<string | null> {
    const userId = platformUserId || await this.discoverUserId(baseUrl, accessToken);
    return this.getApiTokenWithUser(baseUrl, accessToken, userId);
  }

  async getApiTokens(baseUrl: string, accessToken: string, platformUserId?: number): Promise<ApiTokenInfo[]> {
    const userId = platformUserId || await this.discoverUserId(baseUrl, accessToken);
    return this.getApiTokensWithUser(baseUrl, accessToken, userId);
  }

  private async getApiTokenWithUser(baseUrl: string, accessToken: string, userId: number | null): Promise<string | null> {
    const tokens = await this.getApiTokensWithUser(baseUrl, accessToken, userId);
    return selectApiTokenKey(tokens);
  }

  async createApiToken(
    baseUrl: string,
    accessToken: string,
    platformUserId?: number,
    options?: CreateApiTokenOptions,
  ): Promise<boolean> {
    const payload = JSON.stringify(buildOneApiTokenPayload(options));
    const resolvedUserId = platformUserId || await this.discoverUserId(baseUrl, accessToken);

    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/token/`, {
        method: 'POST',
        headers: this.authHeaders(accessToken, resolvedUserId || undefined),
        body: payload,
      });
      if (res?.success) return true;
    } catch {}

    const cookieUserId = resolvedUserId || await this.probeUserIdByCookie(baseUrl, accessToken);
    for (const cookie of this.buildCookieCandidates(accessToken)) {
      try {
        const headers: Record<string, string> = { Cookie: cookie };
        this.appendUserIdCompatibilityHeaders(headers, cookieUserId);
        const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/token/`, {
          method: 'POST',
          headers,
          body: payload,
        });
        if (res?.success) return true;
      } catch {}
    }

    return false;
  }

  async getUserGroups(baseUrl: string, accessToken: string, platformUserId?: number): Promise<string[]> {
    const resolvedUserId = platformUserId || await this.discoverUserId(baseUrl, accessToken);
    let terminalError: string | null = null;
    const fetchGroups = async (fetchPayload: (url: string) => Promise<any>): Promise<string[]> => {
      for (const endpoint of ['/api/user/self/groups', '/api/user_group_map']) {
        try {
          const payload = await fetchPayload(baseUrl + endpoint);
          if (payload?.success === false) terminalError = resolveGroupFetchErrorMessage(payload);
          const groups = this.parseGroupKeys(payload);
          if (groups.length > 0) return Array.from(new Set(groups));
        } catch {
          // 该部署可能只支持另一个分组端点。
        }
      }
      return [];
    };

    const headers = this.authHeaders(accessToken, resolvedUserId || undefined);
    const groups = await fetchGroups((url) => this.fetchJson(url, { headers }));
    if (groups.length > 0) return groups;

    const cookieUserId = resolvedUserId || await this.probeUserIdByCookie(baseUrl, accessToken);
    for (const cookie of this.buildCookieCandidates(accessToken)) {
      const cookieHeaders: Record<string, string> = { Cookie: cookie };
      this.appendUserIdCompatibilityHeaders(cookieHeaders, cookieUserId);
      const cookieGroups = await fetchGroups((url) => this.fetchJsonRaw(url, { headers: cookieHeaders }));
      if (cookieGroups.length > 0) return cookieGroups;
    }

    if (terminalError) {
      throw new Error(terminalError);
    }

    return ['default'];
  }

  async deleteApiToken(
    baseUrl: string,
    accessToken: string,
    tokenKey: string,
    platformUserId?: number,
  ): Promise<boolean> {
    const targetKey = normalizeOneApiTokenKey(tokenKey);
    if (!targetKey) return false;
    const resolvedUserId = platformUserId || await this.discoverUserId(baseUrl, accessToken);

    const pickTokenId = (items: any[]): number | null => {
      for (const item of items) {
        const key = normalizeOneApiTokenKey(item?.key);
        const id = Number.parseInt(String(item?.id), 10);
        if (key && key === targetKey && Number.isFinite(id) && id > 0) {
          return id;
        }
      }
      return null;
    };

    let tokenId: number | null = null;

    try {
      const list = await this.fetchJson<any>(`${baseUrl}/api/token/?p=0&size=100`, {
        headers: this.authHeaders(accessToken, resolvedUserId || undefined),
      });
      tokenId = pickTokenId(readOneApiTokenItems(list) ?? []);
      if (tokenId) {
        const res = await this.fetchJson<any>(`${baseUrl}/api/token/${tokenId}`, {
          method: 'DELETE',
          headers: this.authHeaders(accessToken, resolvedUserId || undefined),
        });
        return !!res?.success;
      }
    } catch {}

    const cookieUserId = resolvedUserId || await this.probeUserIdByCookie(baseUrl, accessToken);
    for (const cookie of this.buildCookieCandidates(accessToken)) {
      const headers: Record<string, string> = { Cookie: cookie };
      this.appendUserIdCompatibilityHeaders(headers, cookieUserId);

      try {
        if (!tokenId) {
          const list = await this.fetchJsonRaw<any>(`${baseUrl}/api/token/?p=0&size=100`, { headers });
          tokenId = pickTokenId(readOneApiTokenItems(list) ?? []);
        }

        if (!tokenId) continue;

        const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/token/${tokenId}`, {
          method: 'DELETE',
          headers,
        });
        if (res?.success) return true;
      } catch {}
    }

    // Upstream key already absent means local deletion is safe.
    if (!tokenId) return true;
    return false;
  }

  private async getApiTokensWithUser(baseUrl: string, accessToken: string, userId: number | null): Promise<ApiTokenInfo[]> {
    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/token/?p=0&size=100`, {
        headers: this.authHeaders(accessToken, userId || undefined),
      });
      const items = readOneApiTokenItems(res);
      if (items) return normalizeOneApiTokens(items, TOKEN_GROUP_FIELDS);
      if (res?.success === true) return [];
    } catch {}

    const cookieTokens = await this.getApiTokensByCookie(baseUrl, accessToken, userId);
    if (cookieTokens.length > 0) return cookieTokens;

    const alternateCookieUserId = await this.probeAlternateUserIdByCookie(baseUrl, accessToken, userId);
    if (alternateCookieUserId) {
      const fallbackTokens = await this.getApiTokensByCookie(baseUrl, accessToken, alternateCookieUserId);
      if (fallbackTokens.length > 0) return fallbackTokens;
    }

    return [];
  }
}
