import { Hono } from 'hono';
import { z } from 'zod';
import {
  BW_KDF_ARGON2ID,
  BW_KDF_PBKDF2,
  MAX_ARGON2_MEMORY_MIB,
  MAX_ARGON2_PARALLELISM,
  MAX_VAULT_KDF_ITERATIONS,
  MIN_ARGON2_MEMORY_MIB,
  MIN_ARGON2_PARALLELISM,
  isValidCipherString,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, getVaultStub, requestIp } from '../lib/account';
import { disconnectBitwardenSockets } from '../lib/bitwarden-http';
import { DOError, doRpc } from '../lib/do';
import { recordAudit } from '../lib/effects';
import { ApiError } from '../lib/http';
import { parseJson } from '../lib/validate';
import { VaultBlobSchema } from '../lib/vault-validation';
import { requireAuth, requireWeb } from '../middleware';

const ConfigureSchema = z.object({
  email: z.string().trim().email().max(254).optional(),
  name: z.string().trim().max(120).optional().nullable(),
  masterPasswordHash: z.string().min(16).max(512),
  key: z.string().refine(isValidCipherString, 'Encrypted symmetric key must be a valid CipherString'),
  privateKey: z
    .string()
    .refine(isValidCipherString, 'Encrypted private key must be a valid CipherString')
    .optional()
    .nullable(),
  publicKey: z.string().max(4096).optional().nullable(),
  kdf: z.union([z.literal(BW_KDF_PBKDF2), z.literal(BW_KDF_ARGON2ID)]),
  kdfIterations: z.number().int().min(1).max(MAX_VAULT_KDF_ITERATIONS),
  kdfMemory: z.number().int().min(MIN_ARGON2_MEMORY_MIB).max(MAX_ARGON2_MEMORY_MIB).optional().nullable(),
  kdfParallelism: z.number().int().min(MIN_ARGON2_PARALLELISM).max(MAX_ARGON2_PARALLELISM).optional().nullable(),
  bridgeKey: VaultBlobSchema.optional().nullable(),
});

const RotateSchema = z.object({
  mode: z.enum(['rewrap', 'rekey']).default('rewrap'),
  currentMasterPasswordHash: z.string().min(16).max(512),
  newMasterPasswordHash: z.string().min(16).max(512),
  email: z.string().trim().email().max(254).optional(),
  name: z.string().trim().max(120).optional().nullable(),
  key: z.string().refine(isValidCipherString, 'Encrypted symmetric key must be a valid CipherString'),
  privateKey: z
    .string()
    .refine(isValidCipherString, 'Encrypted private key must be a valid CipherString')
    .optional()
    .nullable(),
  publicKey: z.string().max(4096).optional().nullable(),
  kdf: z.union([z.literal(BW_KDF_PBKDF2), z.literal(BW_KDF_ARGON2ID)]),
  kdfIterations: z.number().int().min(1).max(MAX_VAULT_KDF_ITERATIONS),
  kdfMemory: z.number().int().min(MIN_ARGON2_MEMORY_MIB).max(MAX_ARGON2_MEMORY_MIB).optional().nullable(),
  kdfParallelism: z.number().int().min(MIN_ARGON2_PARALLELISM).max(MAX_ARGON2_PARALLELISM).optional().nullable(),
  bridgeKey: VaultBlobSchema.optional().nullable(),
  expectedRevision: z.number().int().min(0).optional(),
  ciphers: z.array(z.record(z.string(), z.unknown())).optional(),
  folders: z.array(z.object({ id: z.string().uuid(), name: z.string() })).optional(),
  attachments: z
    .array(
      z.object({
        id: z.string().uuid(),
        cipherId: z.string().uuid(),
        fileName: z.string(),
        key: z.string().nullable().optional(),
      }),
    )
    .optional(),
});

/**
 * Owner management routes for Bitwarden-compatible mobile vault sync (`/api/v1/bitwarden`).
 */
export const bitwardenAdminRoutes = new Hono<AppEnv>();
bitwardenAdminRoutes.use('*', requireAuth, requireWeb);

bitwardenAdminRoutes.get('/status', async (c) => {
  const status = await doRpc('vault.getBitwardenStatus', () =>
    getVaultStub(c.env).getBitwardenStatusRpc(),
  );
  return c.json(status);
});

bitwardenAdminRoutes.get('/key-material', async (c) => {
  const res = await doRpc('vault.getBitwardenKeyMaterial', () =>
    getVaultStub(c.env).getBitwardenKeyMaterialRpc(),
  );
  if (!res.ok || !res.material) {
    throw new DOError(
      res.status ?? 404,
      res.code ?? 'vault_not_configured',
      res.error ?? 'Mobile sync vault is not configured',
    );
  }
  return c.json(res.material);
});

bitwardenAdminRoutes.post('/configure', async (c) => {
  const body = await parseJson(c, ConfigureSchema);
  const accountState = await doRpc('account.getAccountState', () =>
    getAccountStub(c.env).getAccountStateRpc(),
  );
  const email = body.email ?? accountState.email;
  if (!email) {
    throw new ApiError(400, 'email_required', 'Complete owner setup or provide an email address');
  }
  const res = await doRpc('vault.configureBitwarden', () =>
    getVaultStub(c.env).configureBitwardenRpc(JSON.stringify({ ...body, email })),
  );
  if (!res.ok || !res.vaultStatus) {
    throw new DOError(
      res.status ?? 400,
      res.code ?? 'invalid_request',
      res.error ?? 'Bitwarden configure failed',
    );
  }
  await recordAudit(c.env, {
    event: 'bitwarden.configured',
    detail: { kdf: body.kdf, kdfIterations: body.kdfIterations, hasBridgeKey: Boolean(body.bridgeKey) },
    ip: requestIp(c),
  });
  return c.json(res.vaultStatus);
});

bitwardenAdminRoutes.post('/rotate', async (c) => {
  const body = await parseJson(c, RotateSchema);
  const res = await doRpc('vault.rotateBitwarden', () =>
    getVaultStub(c.env).rotateBitwardenRpc(JSON.stringify(body)),
  );
  if (!res.ok || !res.vaultStatus) {
    throw new DOError(
      res.status ?? 400,
      res.code ?? 'invalid_request',
      res.error ?? 'Bitwarden rotate failed',
    );
  }
  await disconnectBitwardenSockets(c.env, `sstamp:${res.previousSecurityStamp}`, 'credentials rotated');
  await recordAudit(c.env, {
    event: 'bitwarden.credentials_rotated',
    detail: { mode: body.mode, kdf: body.kdf, kdfIterations: body.kdfIterations },
    ip: requestIp(c),
  });
  return c.json(res.vaultStatus);
});

bitwardenAdminRoutes.post('/revoke-sessions', async (c) => {
  await doRpc('vault.revokeBitwardenSessions', () =>
    getVaultStub(c.env).revokeBitwardenSessionsRpc(),
  );
  await disconnectBitwardenSockets(c.env, 'scope:bitwarden', 'sessions revoked');
  await recordAudit(c.env, { event: 'bitwarden.sessions_revoked', detail: {}, ip: requestIp(c) });
  return c.json({ ok: true });
});
