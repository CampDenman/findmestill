// SPDX-License-Identifier: Apache-2.0
// FindMeStill Encrypted Recovery Vault v1: zero-knowledge backup for contacts,
// mailbox capabilities, and user-chosen message history via either an unsynced
// `fmsvault1-...` recovery code or a 32-byte WebAuthn Passkey PRF output.

import { encodeBase64Url, maxRecords, verifyCard } from "./discovery.mjs";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const magic = encoder.encode("findmestill.recovery-vault.v1\n");
const prfSalt = encoder.encode("findmestill.recovery-vault.v1.prf-salt");
const prfInfo = encoder.encode("findmestill.recovery-vault.v1.aes256gcm");
const ivBytes = 12;
const tagBytes = 16;

export const maxVaultBytes = 16 * 1024 * 1024;
export const allowedHistoryPolicies = Object.freeze(["none", "30d", "all"]);

export class RecoveryVaultError extends Error {
  constructor(code, message = code) {
    super(message);
    this.name = "RecoveryVaultError";
    this.code = code;
  }
}

function need(condition, code = "invalid_vault", message = code) {
  if (!condition) throw new RecoveryVaultError(code, message);
}

function codeFor(bytes) {
  return "fmsvault1-" + encodeBase64Url(bytes);
}

async function importCodeKey(code, usage) {
  need(
    typeof code === "string"
      && code.length === 53
      && /^fmsvault1-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(code),
    "invalid_code",
    "Invalid vault recovery code",
  );
  const binary = atob(code.slice(10).replaceAll("-", "+").replaceAll("_", "/"));
  const raw = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) raw[i] = binary.charCodeAt(i);
  try {
    need(raw.length === 32 && codeFor(raw) === code, "invalid_code", "Invalid vault recovery code");
    return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, [usage]);
  } finally {
    raw.fill(0);
  }
}

/**
 * Derive an AES-256-GCM vault key from a 32-byte WebAuthn Passkey PRF output
 * using HKDF-SHA256 with strict domain separation.
 */
export async function derivePrfVaultKey(prfOutput, usage) {
  need(prfOutput instanceof Uint8Array && prfOutput.length === 32, "invalid_prf", "Passkey PRF output must be 32 bytes");
  need(usage === "encrypt" || usage === "decrypt", "invalid_usage");
  const ikm = await crypto.subtle.importKey("raw", prfOutput, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: prfSalt, info: prfInfo },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    [usage],
  );
}

async function validateVaultPayload(payload, now) {
  need(payload && typeof payload === "object" && !Array.isArray(payload), "invalid_vault");
  need(payload.v === 1, "invalid_vault");
  need(Number.isSafeInteger(payload.createdAt) && payload.createdAt >= 1, "invalid_vault");
  need(allowedHistoryPolicies.includes(payload.historyPolicy), "invalid_policy");
  need(Array.isArray(payload.pins), "invalid_vault");
  need(Array.isArray(payload.threads), "invalid_vault");
  need(Array.isArray(payload.history), "invalid_vault");

  const seenPins = new Set();
  for (const entry of payload.pins) {
    need(Array.isArray(entry) && entry.length === 2 && !seenPins.has(entry[0]), "invalid_pin");
    const [id, jws] = entry;
    const card = await verifyCard(jws, id, now);
    need(card.revision <= maxRecords, "revision_limit_exceeded");
    seenPins.add(id);
  }

  const excludedThreads = new Set();
  for (const t of payload.threads) {
    need(t && typeof t === "object" && typeof t.threadId === "string" && typeof t.identity === "string", "invalid_thread");
    if (t.excludeHistory === true) excludedThreads.add(t.threadId);
  }

  if (payload.historyPolicy === "none") {
    need(payload.history.length === 0, "history_policy_violation");
  } else {
    for (const item of payload.history) {
      need(item && typeof item === "object" && typeof item.threadId === "string", "invalid_history");
      need(!excludedThreads.has(item.threadId), "history_policy_violation");
    }
  }
  return payload;
}

/**
 * Encrypt a FindMeStill Recovery Vault v1 payload using either a 32-byte WebAuthn PRF
 * output (`prfOutput`) or a freshly generated `fmsvault1-...` recovery code.
 */
export async function exportRecoveryVault(payload, { now = Math.floor(Date.now() / 1000), prfOutput } = {}) {
  await validateVaultPayload(payload, now);
  const plain = encoder.encode(JSON.stringify(payload));
  try {
    need(plain.length + magic.length + ivBytes + tagBytes <= maxVaultBytes, "vault_too_large");
    let key;
    let code = null;
    if (prfOutput !== undefined) {
      key = await derivePrfVaultKey(prfOutput, "encrypt");
    } else {
      const raw = crypto.getRandomValues(new Uint8Array(32));
      try {
        code = codeFor(raw);
        key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
      } finally {
        raw.fill(0);
      }
    }
    const iv = crypto.getRandomValues(new Uint8Array(ivBytes));
    const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: magic }, key, plain);
    const file = new Uint8Array(magic.length + iv.length + encrypted.byteLength);
    file.set(magic);
    file.set(iv, magic.length);
    file.set(new Uint8Array(encrypted), magic.length + iv.length);
    return { file, code };
  } finally {
    plain.fill(0);
  }
}

/**
 * Decrypt and verify a FindMeStill Recovery Vault v1 blob using either a `fmsvault1-...`
 * recovery code (`code`) or a 32-byte WebAuthn PRF output (`prfOutput`).
 */
export async function importRecoveryVault(file, { code, prfOutput, now = Math.floor(Date.now() / 1000) } = {}) {
  need(
    file instanceof Uint8Array
      && file.length <= maxVaultBytes
      && file.length > magic.length + ivBytes + tagBytes
      && magic.every((byte, i) => byte === file[i]),
    "invalid_vault",
  );
  need((code !== undefined) !== (prfOutput !== undefined), "invalid_credentials");
  const key = prfOutput !== undefined
    ? await derivePrfVaultKey(prfOutput, "decrypt")
    : await importCodeKey(code, "decrypt");
  const offset = magic.length + ivBytes;
  let decrypted;
  try {
    decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: file.subarray(magic.length, offset), additionalData: magic },
      key,
      file.subarray(offset),
    );
  } catch {
    throw new RecoveryVaultError("invalid_vault", "Could not decrypt recovery vault");
  }
  const plain = new Uint8Array(decrypted);
  try {
    let parsed;
    try {
      parsed = JSON.parse(decoder.decode(plain));
    } catch {
      throw new RecoveryVaultError("invalid_vault", "Invalid recovery vault payload");
    }
    return await validateVaultPayload(parsed, now);
  } finally {
    plain.fill(0);
  }
}
