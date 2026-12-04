import type { Context } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { HOST_SESSION_COOKIE, SESSION_COOKIE, type ApiErrorBody } from '@clavis/shared';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function errorBody(code: string, message: string, details?: unknown): ApiErrorBody {
  return { error: { code, message, ...(details === undefined ? {} : { details }) } };
}

export function apiError(c: Context, status: number, code: string, message: string, details?: unknown) {
  return c.json(errorBody(code, message, details), status as 400);
}

export function unauthorized(c: Context, message = 'Sign in required') {
  return apiError(c, 401, 'unauthorized', message);
}

export function forbidden(c: Context, message = 'Not allowed') {
  return apiError(c, 403, 'forbidden', message);
}

export function isHttpsRequest(c: Context): boolean {
  return new URL(c.req.url).protocol === 'https:';
}

export function getSessionCookie(c: Context): string | null {
  return getCookie(c, HOST_SESSION_COOKIE) ?? getCookie(c, SESSION_COOKIE) ?? null;
}

export function setSessionCookie(c: Context, token: string, maxAge: number): void {
  if (isHttpsRequest(c)) {
    // `__Host-` prefix enforces Secure + Path=/ + no Domain attribute (RFC 6265bis).
    setCookie(c, HOST_SESSION_COOKIE, token, {
      httpOnly: true,
      secure: true,
      sameSite: 'Strict',
      path: '/',
      maxAge,
    });
    deleteCookie(c, SESSION_COOKIE, {
      path: '/',
      httpOnly: true,
      secure: true,
      sameSite: 'Strict',
    });
    return;
  }
  setCookie(c, SESSION_COOKIE, token, {
    httpOnly: true,
    secure: false,
    sameSite: 'Strict',
    path: '/',
    maxAge,
  });
}

export function clearSessionCookie(c: Context): void {
  if (isHttpsRequest(c)) {
    deleteCookie(c, HOST_SESSION_COOKIE, {
      path: '/',
      httpOnly: true,
      secure: true,
      sameSite: 'Strict',
    });
    deleteCookie(c, SESSION_COOKIE, {
      path: '/',
      httpOnly: true,
      secure: true,
      sameSite: 'Strict',
    });
    return;
  }
  deleteCookie(c, SESSION_COOKIE, { path: '/', httpOnly: true, sameSite: 'Strict' });
}

export function extractBearerToken(authorization: string | null | undefined): string | null {
  if (!authorization || !authorization.startsWith('Bearer ')) return null;
  const token = authorization.slice(7).trim();
  return token || null;
}

export async function safeJsonObject(c: Context): Promise<Record<string, unknown>> {
  try {
    const parsed = await c.req.json();
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

export async function safeJsonRequest(request: Request): Promise<Record<string, unknown>> {
  try {
    const parsed = await request.json();
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

export function safeJsonParse(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}
