import { SELF, createExecutionContext, runInDurableObject } from 'cloudflare:test';
import { env as rawEnv } from 'cloudflare:workers';
import { expect } from 'vitest';
import type { Env } from '../src/env';
import worker from '../src';

export const env = rawEnv as unknown as Env;

export const TEST_ORIGIN = 'https://clavis.test';
export const TEST_EMAIL = 'owner@example.com';
export const TEST_SECRET = 'correct-horse-battery-staple';

export async function resetState(): Promise<void> {
  const { abortAllDurableObjects, reset } = await import('cloudflare:test');
  await abortAllDurableObjects();
  await reset();
  const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
  await runInDurableObject(account, async (_instance, state) => {
    await state.storage.deleteAll();
  });
  const vault = env.VAULT.get(env.VAULT.idFromName('owner'));
  await runInDurableObject(vault, async (_instance, state) => {
    await state.storage.deleteAll();
  });
  const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
  await runInDurableObject(gateway, async (_instance, state) => {
    await state.storage.deleteAll();
  });
  await abortAllDurableObjects();
}

export interface ApiOptions {
  method?: string;
  body?: unknown;
  cookie?: string | null;
  bearer?: string | null;
  origin?: string | null;
  headers?: Record<string, string>;
}

export async function api(path: string, options: ApiOptions = {}): Promise<Response> {
  const headers = new Headers(options.headers);
  const origin = options.origin === undefined ? TEST_ORIGIN : options.origin;
  if (origin) headers.set('origin', origin);
  if (options.body !== undefined && !headers.has('content-type')) {
    headers.set('content-type', 'application/json');
  }
  if (options.cookie) headers.set('cookie', options.cookie);
  if (options.bearer) headers.set('authorization', `Bearer ${options.bearer}`);
  return SELF.fetch(`${TEST_ORIGIN}${path}`, {
    method: options.method ?? (options.body === undefined ? 'GET' : 'POST'),
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
}

export function cookieFrom(response: Response): string {
  const setCookie = response.headers.get('set-cookie');
  expect(setCookie).toBeTruthy();
  return setCookie!.split(';')[0];
}

export async function readJson<T>(response: Response): Promise<T> {
  return (await response.json()) as T;
}

export async function seedOwner(options: {
  domain?: string | null;
  vault?: boolean;
} = {}): Promise<{ cookie: string; email: string }> {
  const response = await api('/api/v1/setup', {
    method: 'POST',
    body: {
      email: TEST_EMAIL,
      secret: TEST_SECRET,
    },
  });
  expect(response.status).toBe(201);
  const cookie = cookieFrom(response);
  const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
  if (options.domain !== null) {
    await account.fetch('https://do/domain', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ domain: options.domain ?? 'example.com', mxOk: true }),
    });
  }
  if (options.vault) {
    await account.fetch('https://do/vault-key', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        kdf: { name: 'PBKDF2-SHA256', iterations: 100_000, salt: 'AAAAAAAAAAAAAAAAAAAAAA==' },
        check: {
          v: 1,
          alg: 'AES-256-GCM',
          iv: 'AAAAAAAAAAAAAAAA',
          ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAA',
        },
      }),
    });
  }
  return { cookie, email: TEST_EMAIL };
}

export async function createIdentity(
  cookie: string,
  origin = 'https://github.com',
  label?: string,
): Promise<{ id: string; alias: string; origin: string; site: string; registrableDomain: string }> {
  const response = await api('/api/v1/identities', {
    method: 'POST',
    cookie,
    body: { origin, ...(label ? { label } : {}) },
  });
  expect(response.status).toBe(201);
  return readJson(response);
}

export function buildEmail(input: {
  to: string;
  from?: string;
  fromName?: string;
  subject?: string;
  text?: string;
  html?: string;
  messageId?: string;
  authenticationResults?: string | null;
  extraHeaders?: Record<string, string>;
}): ForwardableEmailMessage {
  const from = input.from ?? 'noreply@github.com';
  const headers: Record<string, string> = {
    From: input.fromName ? `"${input.fromName}" <${from}>` : from,
    To: input.to,
    Subject: input.subject ?? 'Your verification code',
    'Message-ID': input.messageId ?? `<${crypto.randomUUID()}@github.com>`,
    'MIME-Version': '1.0',
    Date: new Date().toUTCString(),
    ...(input.authenticationResults === null
      ? {}
      : {
          'Authentication-Results':
            input.authenticationResults ??
            'mx.cloudflare.net; dkim=pass header.d=github.com header.s=pf2023; dmarc=pass header.from=github.com; spf=pass smtp.mailfrom=noreply@github.com',
        }),
    ...(input.extraHeaders ?? {}),
  };
  const body = input.html ?? input.text ?? 'Your verification code is 482913';
  const contentType = input.html ? 'text/html; charset=utf-8' : 'text/plain; charset=utf-8';
  const rawString = `${Object.entries(headers)
    .map(([key, value]) => `${key}: ${value}`)
    .join('\r\n')}\r\nContent-Type: ${contentType}\r\n\r\n${body}`;
  const raw = new TextEncoder().encode(rawString);
  return {
    from,
    to: input.to,
    headers: new Headers(headers),
    raw: new Response(raw).body,
    rawSize: raw.byteLength,
  } as unknown as ForwardableEmailMessage;
}

export async function deliverEmail(message: ForwardableEmailMessage): Promise<void> {
  await worker.email!(message, env, createExecutionContext());
}

export async function readJsonBody<T>(response: Response): Promise<T> {
  return (await response.json()) as T;
}
