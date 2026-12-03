import { z } from 'zod';
import {
  API_PERMISSION_TIERS,
  AUTH_INJECTION_MODES,
  CAPABILITY_API_TOOLS,
  DEFAULT_JIT_LEASE_TTL_SECONDS,
  GATEWAY_TOOL_NAMES,
  MAX_JIT_LEASE_TTL_SECONDS,
  MIN_JIT_LEASE_TTL_SECONDS,
  SHARE_CRYPTO_VERSIONS,
  normalizeDomainPattern,
  normalizePathPattern,
} from '@clavis/shared';

/**
 * Request validation schemas for Clavis AI Custody Gateway endpoints.
 * Keeps gateway route modules focused on HTTP routing and side-effect orchestration.
 */

const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const domainPatternSchema = z
  .string()
  .trim()
  .min(1)
  .max(253)
  .transform((val, ctx) => {
    const normalized = normalizeDomainPattern(val);
    if (!normalized) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'One or more allowedDomains are malformed',
      });
      return z.NEVER;
    }
    return normalized;
  });

const pathPatternSchema = z
  .string()
  .trim()
  .min(1)
  .max(512)
  .transform((val, ctx) => {
    const normalized = normalizePathPattern(val);
    if (!normalized) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: `Invalid URL path policy pattern: "${val}"`,
      });
      return z.NEVER;
    }
    return normalized;
  });

export const authInjectionSchema = z
  .object({
    mode: z.enum(AUTH_INJECTION_MODES).default('bearer'),
    headerName: z.string().trim().min(1).max(64).regex(HTTP_TOKEN_RE).optional(),
    prefix: z.string().max(32).optional(),
    queryParam: z.string().trim().min(1).max(64).optional(),
    envVarName: z.string().trim().regex(/^[A-Z_][A-Z0-9_]{0,63}$/).optional(),
    // HMAC signing fields (`hmac-sha256` / `hmac-sha512`)
    stringToSign: z.string().min(1).max(512).optional(),
    signatureHeader: z.string().trim().min(1).max(64).regex(HTTP_TOKEN_RE).optional(),
    timestampHeader: z.string().trim().min(1).max(64).regex(HTTP_TOKEN_RE).optional(),
    timestampFormat: z.enum(['unix-seconds', 'unix-millis', 'rfc3339']).optional(),
    encoding: z.enum(['hex', 'base64']).optional(),
    keyEncoding: z.enum(['raw', 'base64', 'hex']).optional(),
    keyId: z.string().trim().min(1).max(256).optional(),
    keyHeader: z.string().trim().min(1).max(64).regex(HTTP_TOKEN_RE).optional(),
    // AWS SigV4 fields (`aws-sigv4`)
    accessKeyId: z.string().trim().min(1).max(128).optional(),
    awsRegion: z
      .string()
      .trim()
      .min(1)
      .max(64)
      .regex(/^[a-z0-9-]+$/i)
      .optional(),
    awsService: z
      .string()
      .trim()
      .min(1)
      .max(64)
      .regex(/^[a-z0-9-]+$/i)
      .optional(),
  })
  .superRefine((cfg, ctx) => {
    if (cfg.mode === 'aws-sigv4') {
      if (!cfg.accessKeyId) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['accessKeyId'],
          message: 'accessKeyId is required when authInjection.mode is "aws-sigv4"',
        });
      }
      if (!cfg.awsRegion) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['awsRegion'],
          message: 'awsRegion is required when authInjection.mode is "aws-sigv4"',
        });
      }
      if (!cfg.awsService) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['awsService'],
          message: 'awsService is required when authInjection.mode is "aws-sigv4"',
        });
      }
    }
  });

export const createCredentialSchema = z.object({
  identityId: z.string().uuid().nullable().optional(),
  service: z.string().trim().min(1).max(80),
  groupName: z.string().trim().min(1).max(40).optional(),
  connectorKind: z.enum(['http_api', 'mail', 'mcp_upstream', 'env_secret']).optional(),
  connectorFamily: z.enum(['api', 'mail']).optional(),
  credentialType: z.enum(['api_key', 'mcp_bearer', 'oauth_client', 'env_secret']).optional(),
  ownerMode: z.enum(['human', 'agent', 'shared']).default('shared'),
  assignedAgentId: z.string().uuid().nullable().optional(),
  label: z.string().trim().min(1).max(120),
  allowedDomains: z.array(domainPatternSchema).min(1).max(20),
  allowedPaths: z.array(pathPatternSchema).max(50).optional(),
  deniedPaths: z.array(pathPatternSchema).max(50).optional(),
  allowedMethods: z
    .array(z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']))
    .min(1)
    .max(6)
    .optional(),
  authInjection: authInjectionSchema.optional(),
  probeUrl: z.string().url().nullable().optional(),
  secretValue: z.string().min(4).max(8192),
  source: z.enum(['console', 'extension_capture', 'cli']).optional(),
});

export const updateCredentialSchema = z.object({
  identityId: z.string().uuid().nullable().optional(),
  groupName: z.string().trim().min(1).max(40).optional(),
  ownerMode: z.enum(['human', 'agent', 'shared']).optional(),
  assignedAgentId: z.string().uuid().nullable().optional(),
  label: z.string().trim().min(1).max(120).optional(),
  allowedDomains: z.array(domainPatternSchema).min(1).max(20).optional(),
  allowedPaths: z.array(pathPatternSchema).max(50).optional(),
  deniedPaths: z.array(pathPatternSchema).max(50).optional(),
  allowedMethods: z
    .array(z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']))
    .min(1)
    .max(6)
    .optional(),
  authInjection: authInjectionSchema.optional(),
  probeUrl: z.string().url().nullable().optional(),
  secretValue: z.string().min(4).max(8192).optional(),
  status: z.enum(['active', 'paused', 'revoked']).optional(),
});

export const createAgentSchema = z.object({
  name: z.string().trim().min(1).max(80),
  clientType: z.enum(['mcp', 'cli', 'hybrid']).default('mcp'),
  expiresInDays: z.number().int().min(1).max(365).default(30),
  defaultTier: z.enum(API_PERMISSION_TIERS).default('off'),
});

export const updateAgentSchema = z.object({
  name: z.string().trim().min(1).max(80).optional(),
  expiresAt: z.string().datetime().optional(),
  defaultTier: z.enum(API_PERMISSION_TIERS).optional(),
});

export const upsertRuleSchema = z.object({
  agentId: z.string().uuid(),
  targetKind: z.enum(['credential', 'group', 'wildcard']),
  targetPattern: z.string().trim().min(1).max(120),
  connectorFamily: z.enum(['api', 'mail']),
  tier: z.enum(['off', 'read', 'confirm', 'full', 'draft', 'manage', 'read_write']),
  allowJitLease: z.boolean().optional(),
  maxLeaseTtlSeconds: z.number().int().min(MIN_JIT_LEASE_TTL_SECONDS).max(MAX_JIT_LEASE_TTL_SECONDS).optional(),
});

export const upsertQuotaSchema = z.object({
  credentialId: z.string().trim().min(1).max(120),
  toolName: z.enum(GATEWAY_TOOL_NAMES),
  dailyCallLimit: z.number().int().min(1).max(100_000),
  dailyCostLimitUsd: z.number().positive().max(10_000).nullable().optional(),
});

export const resetQuotaSchema = z.object({
  credentialId: z.string().min(1),
  toolName: z.enum(GATEWAY_TOOL_NAMES),
});

// B1: Never accept caller-supplied toolName; toolName is derived strictly from HTTP method.
export const invokeSchema = z.object({
  credentialId: z.string().uuid().optional(),
  service: z.string().trim().min(1).max(80).optional(),
  method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']).default('GET'),
  url: z.string().url(),
  headers: z
    .record(z.string().min(1).max(128).regex(HTTP_TOKEN_RE), z.string().max(8192))
    .refine((h) => Object.keys(h).length <= 64, { message: 'Too many request headers (max 64)' })
    .optional(),
  body: z.string().max(128 * 1024).optional(),
  approvalId: z.string().uuid().optional(),
  costEstimateUsd: z.number().finite().min(0).max(1000).optional(),
});

export const probeSchema = z.object({
  credentialId: z.string().uuid().optional(),
  service: z.string().trim().min(1).max(80).optional(),
  url: z.string().url().optional(),
});

export const leaseSchema = z.object({
  credentialId: z.string().uuid().optional(),
  service: z.string().trim().min(1).max(80).optional(),
  ttlSeconds: z
    .number()
    .int()
    .min(MIN_JIT_LEASE_TTL_SECONDS)
    .max(MAX_JIT_LEASE_TTL_SECONDS)
    .default(DEFAULT_JIT_LEASE_TTL_SECONDS),
  approvalId: z.string().uuid().optional(),
});

export const webAuthnChallengeSchema = z.object({
  purpose: z.enum(['register', 'delete']).default('register'),
  targetId: z.string().uuid().optional(),
});

export const registerWebAuthnSchema = z.object({
  credentialId: z.string().min(8).max(512),
  label: z.string().trim().min(1).max(80),
  publicKeySpki: z.string().min(20).max(2048),
  transports: z.array(z.string()).max(6).optional(),
  challengeId: z.string().uuid(),
  clientDataJSON: z.string().min(16).max(8192),
});

export const webAuthnAssertionSchema = z.object({
  credentialId: z.string().min(8),
  authenticatorData: z.string().min(16),
  clientDataJSON: z.string().min(16),
  signature: z.string().min(16),
});

export const deleteWebAuthnSchema = z.object({
  challengeId: z.string().uuid().optional(),
  ownerPassphrase: z.string().min(1).max(200).optional(),
  assertion: webAuthnAssertionSchema.optional(),
});

export const resolveApprovalSchema = z.object({
  decision: z.enum(['approve', 'refuse']),
  trustWindowMinutes: z.number().int().min(1).max(240).nullable().optional(),
  trustWindowScope: z.enum(['read_only', 'all_tools']).optional(),
  assertion: webAuthnAssertionSchema.optional(),
});

export const createShareSchema = z.object({
  label: z.string().trim().min(1).max(120),
  cryptoVersion: z.enum(SHARE_CRYPTO_VERSIONS),
  envelope: z.string().min(16).max(65_536),
  senderPublicKeyJwk: z.record(z.string(), z.unknown()).nullable().optional(),
  burnAfterReading: z.boolean().default(true),
  maxViews: z.number().int().min(1).max(50).optional(),
  expiresInHours: z.number().int().min(1).max(168).default(24),
});

// B2: Explicitly allow only API capability tools (never '*' or mail.*)
export const createCapabilitySchema = z.object({
  label: z.string().trim().min(1).max(80),
  credentialIds: z.array(z.string().uuid()).min(1).max(20),
  allowedTools: z.array(z.enum(CAPABILITY_API_TOOLS)).min(1).max(20),
  tier: z.enum(['read', 'confirm', 'full']).default('read'),
  dailyCallLimit: z.number().int().min(1).max(10_000).default(100),
  expiresInDays: z.number().int().min(1).max(90).default(7),
});

export const createMailDraftSchema = z.object({
  identityId: z.string().uuid(),
  toAddress: z.string().trim().email().max(254),
  subject: z.string().trim().min(1).max(300),
  body: z.string().max(100_000).default(''),
});

export const updateMailDraftSchema = z.object({
  identityId: z.string().uuid().optional(),
  toAddress: z.string().trim().email().max(254).optional(),
  subject: z.string().trim().min(1).max(300).optional(),
  body: z.string().max(100_000).optional(),
  status: z.enum(['draft', 'sent', 'discarded']).optional(),
});

export const sendMailDraftSchema = z.object({
  credentialId: z.string().uuid().optional(),
  markSentManually: z.boolean().optional(),
});
