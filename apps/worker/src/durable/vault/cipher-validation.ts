import { isValidCipherString } from '@clavis/shared';
import { isUuid } from '../../lib/ids';
import type { CipherPayload } from './context';

/**
 * Pure Bitwarden CipherString payload schema validation for VaultDO.
 * Rejects unencrypted plaintext fields and unsupported keys across all 5 cipher types.
 */

const CARD_ENCRYPTED_FIELDS = [
  'cardholderName',
  'brand',
  'number',
  'expMonth',
  'expYear',
  'code',
] as const;

const IDENTITY_ENCRYPTED_FIELDS = [
  'title',
  'firstName',
  'middleName',
  'lastName',
  'address1',
  'address2',
  'address3',
  'city',
  'state',
  'postalCode',
  'country',
  'company',
  'email',
  'phone',
  'ssn',
  'username',
  'passportNumber',
  'licenseNumber',
] as const;

const SSH_KEY_ENCRYPTED_FIELDS = ['privateKey', 'publicKey', 'keyFingerprint'] as const;

const FIDO2_REQUIRED_CIPHER_FIELDS = [
  'credentialId',
  'keyType',
  'keyAlgorithm',
  'keyCurve',
  'keyValue',
  'rpId',
  'userHandle',
  'counter',
] as const;

const FIDO2_OPTIONAL_CIPHER_FIELDS = [
  'userName',
  'rpName',
  'userDisplayName',
  'discoverable',
] as const;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function validateEncryptedObject(
  obj: Record<string, unknown>,
  allowedFields: readonly string[],
  label: string,
): { ok: true; value: Record<string, string | null> } | { ok: false; error: string } {
  const allowed = new Set(allowedFields);
  const out: Record<string, string | null> = {};
  for (const [key, val] of Object.entries(obj)) {
    if (!allowed.has(key)) {
      return { ok: false, error: `${label}.${key} is not a supported field` };
    }
    if (val === null || val === undefined) {
      out[key] = null;
      continue;
    }
    if (!isValidCipherString(val)) {
      return { ok: false, error: `${label}.${key} must be a client-encrypted CipherString` };
    }
    out[key] = val;
  }
  return { ok: true, value: out };
}

function validateLoginPayload(
  rawLogin: Record<string, unknown>,
): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
  const allowedLoginKeys = new Set([
    'username',
    'password',
    'totp',
    'uris',
    'uri',
    'fido2Credentials',
    'passwordRevisionDate',
    'autofillOnPageLoad',
  ]);
  for (const k of Object.keys(rawLogin)) {
    if (!allowedLoginKeys.has(k)) {
      return { ok: false, error: `login.${k} is not a supported field` };
    }
  }
  const cleanLogin: Record<string, unknown> = {};
  for (const key of ['username', 'password', 'totp', 'uri'] as const) {
    const v = rawLogin[key];
    if (v !== undefined) {
      if (v !== null && !isValidCipherString(v)) {
        return { ok: false, error: `login.${key} must be a client-encrypted CipherString` };
      }
      cleanLogin[key] = v;
    }
  }
  if (rawLogin.uris !== undefined && rawLogin.uris !== null) {
    if (!Array.isArray(rawLogin.uris) || rawLogin.uris.length > 100) {
      return { ok: false, error: 'login.uris must be an array of at most 100 entries' };
    }
    const cleanUris: Array<Record<string, unknown>> = [];
    for (const item of rawLogin.uris) {
      if (!isRecord(item)) return { ok: false, error: 'Each login.uris entry must be an object' };
      for (const k of Object.keys(item)) {
        if (k !== 'uri' && k !== 'uriChecksum' && k !== 'match') {
          return { ok: false, error: `login.uris.${k} is not a supported field` };
        }
      }
      if (item.uri !== undefined && item.uri !== null && !isValidCipherString(item.uri)) {
        return { ok: false, error: 'login.uris[].uri must be a client-encrypted CipherString' };
      }
      if (
        item.uriChecksum !== undefined &&
        item.uriChecksum !== null &&
        !isValidCipherString(item.uriChecksum)
      ) {
        return {
          ok: false,
          error: 'login.uris[].uriChecksum must be a client-encrypted CipherString',
        };
      }
      if (
        item.match !== undefined &&
        item.match !== null &&
        (typeof item.match !== 'number' || !Number.isInteger(item.match) || item.match < 0 || item.match > 5)
      ) {
        return { ok: false, error: 'login.uris[].match must be an integer 0..5 or null' };
      }
      cleanUris.push({
        uri: item.uri ?? null,
        ...(item.uriChecksum !== undefined ? { uriChecksum: item.uriChecksum } : {}),
        match: item.match ?? null,
      });
    }
    cleanLogin.uris = cleanUris;
  }
  if (rawLogin.fido2Credentials !== undefined && rawLogin.fido2Credentials !== null) {
    if (!Array.isArray(rawLogin.fido2Credentials) || rawLogin.fido2Credentials.length > 20) {
      return { ok: false, error: 'login.fido2Credentials must be an array of at most 20 passkeys' };
    }
    const allowedFido = new Set([
      ...FIDO2_REQUIRED_CIPHER_FIELDS,
      ...FIDO2_OPTIONAL_CIPHER_FIELDS,
      'creationDate',
    ]);
    const cleanPasskeys: Array<Record<string, unknown>> = [];
    for (const pk of rawLogin.fido2Credentials) {
      if (!isRecord(pk)) return { ok: false, error: 'Each fido2Credential must be an object' };
      for (const k of Object.keys(pk)) {
        if (!allowedFido.has(k)) {
          return { ok: false, error: `login.fido2Credentials.${k} is not a supported field` };
        }
      }
      const entry: Record<string, unknown> = {};
      for (const reqField of FIDO2_REQUIRED_CIPHER_FIELDS) {
        if (!isValidCipherString(pk[reqField])) {
          return {
            ok: false,
            error: `login.fido2Credentials[].${reqField} must be a client-encrypted CipherString`,
          };
        }
        entry[reqField] = pk[reqField];
      }
      for (const optField of FIDO2_OPTIONAL_CIPHER_FIELDS) {
        const val = pk[optField];
        if (val !== undefined && val !== null && !isValidCipherString(val)) {
          return {
            ok: false,
            error: `login.fido2Credentials[].${optField} must be a client-encrypted CipherString`,
          };
        }
        if (val !== undefined) entry[optField] = val;
      }
      if (pk.creationDate !== undefined && pk.creationDate !== null) {
        if (typeof pk.creationDate !== 'string' || !Number.isFinite(Date.parse(pk.creationDate))) {
          return { ok: false, error: 'login.fido2Credentials[].creationDate must be an ISO timestamp' };
        }
        entry.creationDate = pk.creationDate;
      }
      cleanPasskeys.push(entry);
    }
    cleanLogin.fido2Credentials = cleanPasskeys;
  }
  if (rawLogin.passwordRevisionDate !== undefined && rawLogin.passwordRevisionDate !== null) {
    if (
      typeof rawLogin.passwordRevisionDate !== 'string' ||
      !Number.isFinite(Date.parse(rawLogin.passwordRevisionDate))
    ) {
      return { ok: false, error: 'login.passwordRevisionDate must be an ISO timestamp or null' };
    }
    cleanLogin.passwordRevisionDate = rawLogin.passwordRevisionDate;
  }
  if (rawLogin.autofillOnPageLoad !== undefined && rawLogin.autofillOnPageLoad !== null) {
    if (typeof rawLogin.autofillOnPageLoad !== 'boolean') {
      return { ok: false, error: 'login.autofillOnPageLoad must be a boolean or null' };
    }
    cleanLogin.autofillOnPageLoad = rawLogin.autofillOnPageLoad;
  }
  return { ok: true, value: cleanLogin };
}

export function validateCipherInput(
  body: Record<string, unknown>,
):
  | {
      ok: true;
      value: {
        type: number;
        folderId: string | null;
        name: string;
        payload: CipherPayload;
      };
    }
  | { ok: false; error: string } {
  const type = typeof body.type === 'number' ? body.type : Number(body.type);
  if (!Number.isInteger(type) || type < 1 || type > 5) {
    return { ok: false, error: 'Cipher type must be an integer between 1 and 5' };
  }
  if (!isValidCipherString(body.name)) {
    return { ok: false, error: 'Cipher name must be a valid client-encrypted CipherString' };
  }
  if (body.notes !== undefined && body.notes !== null && !isValidCipherString(body.notes)) {
    return { ok: false, error: 'Cipher notes must be a valid CipherString or null' };
  }
  if (body.key !== undefined && body.key !== null && !isValidCipherString(body.key)) {
    return { ok: false, error: 'Cipher key must be a valid CipherString or null' };
  }
  const folderId =
    typeof body.folderId === 'string' && body.folderId.length > 0 ? body.folderId : null;
  if (folderId && !isUuid(folderId)) {
    return { ok: false, error: 'folderId must be a valid UUID' };
  }

  // Validate login (Type 1) including URIs and FIDO2 passkeys
  let login: Record<string, unknown> | null = null;
  if (body.login !== undefined && body.login !== null) {
    if (!isRecord(body.login)) return { ok: false, error: 'login must be an object' };
    const checkedLogin = validateLoginPayload(body.login);
    if (!checkedLogin.ok) return checkedLogin;
    login = checkedLogin.value;
  }

  // Validate secureNote (Type 2)
  let secureNote: Record<string, unknown> | null = null;
  if (body.secureNote !== undefined && body.secureNote !== null) {
    if (!isRecord(body.secureNote)) return { ok: false, error: 'secureNote must be an object' };
    for (const k of Object.keys(body.secureNote)) {
      if (k !== 'type') return { ok: false, error: `secureNote.${k} is not a supported field` };
    }
    const noteType = body.secureNote.type ?? 0;
    if (noteType !== 0) return { ok: false, error: 'secureNote.type must be 0' };
    secureNote = { type: 0 };
  }

  // Validate card (Type 3)
  let card: Record<string, unknown> | null = null;
  if (body.card !== undefined && body.card !== null) {
    if (!isRecord(body.card)) return { ok: false, error: 'card must be an object' };
    const checked = validateEncryptedObject(body.card, CARD_ENCRYPTED_FIELDS, 'card');
    if (!checked.ok) return checked;
    card = checked.value;
  }

  // Validate identity (Type 4)
  let identity: Record<string, unknown> | null = null;
  if (body.identity !== undefined && body.identity !== null) {
    if (!isRecord(body.identity)) return { ok: false, error: 'identity must be an object' };
    const checked = validateEncryptedObject(body.identity, IDENTITY_ENCRYPTED_FIELDS, 'identity');
    if (!checked.ok) return checked;
    identity = checked.value;
  }

  // Validate sshKey (Type 5)
  let sshKey: Record<string, unknown> | null = null;
  if (body.sshKey !== undefined && body.sshKey !== null) {
    if (!isRecord(body.sshKey)) return { ok: false, error: 'sshKey must be an object' };
    const checked = validateEncryptedObject(body.sshKey, SSH_KEY_ENCRYPTED_FIELDS, 'sshKey');
    if (!checked.ok) return checked;
    sshKey = checked.value;
  }

  // Validate custom fields
  let fields: Array<Record<string, unknown>> | null = null;
  if (body.fields !== undefined && body.fields !== null) {
    if (!Array.isArray(body.fields) || body.fields.length > 100) {
      return { ok: false, error: 'fields must be an array of at most 100 entries' };
    }
    const cleanFields: Array<Record<string, unknown>> = [];
    for (const f of body.fields) {
      if (!isRecord(f)) return { ok: false, error: 'Each custom field must be an object' };
      for (const k of Object.keys(f)) {
        if (k !== 'type' && k !== 'name' && k !== 'value' && k !== 'linkedId') {
          return { ok: false, error: `fields.${k} is not a supported field` };
        }
      }
      const fieldType = typeof f.type === 'number' ? f.type : Number(f.type);
      if (!Number.isInteger(fieldType) || fieldType < 0 || fieldType > 3) {
        return { ok: false, error: 'fields[].type must be an integer 0..3' };
      }
      if (f.name !== undefined && f.name !== null && !isValidCipherString(f.name)) {
        return { ok: false, error: 'fields[].name must be a client-encrypted CipherString' };
      }
      if (f.value !== undefined && f.value !== null && !isValidCipherString(f.value)) {
        return { ok: false, error: 'fields[].value must be a client-encrypted CipherString' };
      }
      if (f.linkedId !== undefined && f.linkedId !== null && typeof f.linkedId !== 'number') {
        return { ok: false, error: 'fields[].linkedId must be a number or null' };
      }
      cleanFields.push({
        type: fieldType,
        name: f.name ?? null,
        value: f.value ?? null,
        ...(f.linkedId !== undefined ? { linkedId: f.linkedId } : {}),
      });
    }
    fields = cleanFields;
  }

  // Validate passwordHistory
  let passwordHistory: Array<Record<string, unknown>> | null = null;
  if (body.passwordHistory !== undefined && body.passwordHistory !== null) {
    if (!Array.isArray(body.passwordHistory) || body.passwordHistory.length > 50) {
      return { ok: false, error: 'passwordHistory must be an array of at most 50 entries' };
    }
    const cleanHistory: Array<Record<string, unknown>> = [];
    for (const h of body.passwordHistory) {
      if (!isRecord(h)) return { ok: false, error: 'Each passwordHistory entry must be an object' };
      for (const k of Object.keys(h)) {
        if (k !== 'password' && k !== 'lastUsedDate') {
          return { ok: false, error: `passwordHistory.${k} is not a supported field` };
        }
      }
      if (!isValidCipherString(h.password)) {
        return {
          ok: false,
          error: 'passwordHistory[].password must be a client-encrypted CipherString',
        };
      }
      if (typeof h.lastUsedDate !== 'string' || !Number.isFinite(Date.parse(h.lastUsedDate))) {
        return {
          ok: false,
          error: 'passwordHistory[].lastUsedDate must be an ISO timestamp string',
        };
      }
      cleanHistory.push({ password: h.password, lastUsedDate: h.lastUsedDate });
    }
    passwordHistory = cleanHistory;
  }

  return {
    ok: true,
    value: {
      type,
      folderId,
      name: body.name,
      payload: {
        notes: typeof body.notes === 'string' ? body.notes : null,
        favorite: Boolean(body.favorite),
        reprompt:
          typeof body.reprompt === 'number'
            ? Math.max(0, Math.min(1, Math.trunc(body.reprompt)))
            : 0,
        key: typeof body.key === 'string' ? body.key : null,
        login,
        secureNote,
        card,
        identity,
        sshKey,
        fields,
        passwordHistory,
      },
    },
  };
}
