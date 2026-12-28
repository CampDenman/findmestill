// SPDX-License-Identifier: Apache-2.0
// FindMeStill Desk Device Authority v0.1 and Delivery Envelope Padding.
// Zero runtime dependencies; works identically in browsers and Node.js 24+ via Web Crypto.

import {
  DiscoveryError,
  decodeBase64Url,
  encodeBase64Url,
  maxClockSkew,
  maxLifetime,
  validateContactId,
} from "./discovery.mjs";

export const deskDeviceProfile = "findmestill-desk-device-v0.1";
export const maxAuthorizationBytes = 2048;
export const allowedDeskScopes = Object.freeze(["desk.message", "desk.call"]);
export const envelopeBuckets = Object.freeze([1024, 4096, 16384, 65536]);

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const protectedHeaderJson = `{"alg":"Ed25519","typ":"${deskDeviceProfile}"}`;
const protectedHeaderSegment = encodeBase64Url(encoder.encode(protectedHeaderJson));
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function need(condition, code = "invalid_authorization") {
  if (!condition) throw new DiscoveryError(code);
}

function validateClock(now) {
  need(Number.isSafeInteger(now) && now >= 1, "invalid_clock");
  return now;
}

function validateUuid(value, code = "invalid_authorization") {
  need(typeof value === "string" && uuidPattern.test(value), code);
  return value;
}

function validateRawEd25519Key(value, code = "invalid_authorization") {
  need(typeof value === "string" && value.length === 43, code);
  const bytes = decodeBase64Url(value, 43);
  need(bytes.length === 32, code);
  return value;
}

function validateScopes(scopes) {
  need(Array.isArray(scopes) && scopes.length >= 1 && scopes.length <= allowedDeskScopes.length, "invalid_scope");
  const seen = new Set();
  for (const scope of scopes) {
    need(typeof scope === "string" && allowedDeskScopes.includes(scope) && !seen.has(scope), "invalid_scope");
    seen.add(scope);
  }
  const sorted = [...scopes].sort();
  need(scopes.every((scope, i) => scope === sorted[i]), "invalid_scope");
  return sorted;
}

function canonicalJwk(jwk) {
  need(
    jwk
      && typeof jwk === "object"
      && !Array.isArray(jwk)
      && Object.keys(jwk).length === 3
      && jwk.crv === "Ed25519"
      && jwk.kty === "OKP"
      && typeof jwk.x === "string"
      && decodeBase64Url(jwk.x, 43).length === 32,
    "invalid_authorization",
  );
  return { crv: "Ed25519", kty: "OKP", x: jwk.x };
}

/** Derive a canonical `fms1-` Contact ID from an Ed25519 public JWK (RFC 7638 thumbprint). */
export async function deriveContactId(jwk) {
  const canonical = canonicalJwk(jwk);
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(JSON.stringify(canonical)));
  return "fms1-" + encodeBase64Url(new Uint8Array(digest));
}

/**
 * Sign a compact JWS (`findmestill-desk-device-v0.1`) binding a FindMeStill `fms1-` root
 * key to an authorized desk device's 32-byte Ed25519 MLS signature key.
 */
export async function signDeskDeviceAuthorization({
  privateKey,
  publicJwk,
  deviceId,
  memberId,
  devicePublicKey,
  scopes = ["desk.message"],
  issuedAt,
  expiresAt,
}) {
  const jwk = canonicalJwk(publicJwk);
  const identity = await deriveContactId(jwk);
  validateUuid(deviceId);
  validateUuid(memberId);
  const normalizedDeviceKey = validateRawEd25519Key(devicePublicKey);
  const normalizedScopes = validateScopes([...scopes].sort());
  validateClock(issuedAt);
  validateClock(expiresAt);
  need(expiresAt > issuedAt && expiresAt - issuedAt <= maxLifetime, "invalid_lifetime");

  const payload = [
    deskDeviceProfile,
    identity,
    jwk,
    deviceId,
    memberId,
    normalizedDeviceKey,
    normalizedScopes,
    issuedAt,
    expiresAt,
  ];
  const payloadSegment = encodeBase64Url(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${protectedHeaderSegment}.${payloadSegment}`;
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, encoder.encode(signingInput)));
  need(signature.length === 64, "invalid_signature");
  const compactJws = `${signingInput}.${encodeBase64Url(signature)}`;
  need(compactJws.length <= maxAuthorizationBytes, "authorization_too_large");
  return compactJws;
}

/**
 * Verify a compact JWS (`findmestill-desk-device-v0.1`) against an expected `fms1-` identity
 * and current Unix clock (seconds). Fails closed on expiry, clock skew, key mismatch, or tampering.
 */
export async function verifyDeskDeviceAuthorization(compactJws, expectedIdentity, now, options = {}) {
  validateContactId(expectedIdentity);
  validateClock(now);
  need(typeof compactJws === "string" && compactJws.length > 0 && compactJws.length <= maxAuthorizationBytes);

  const parts = compactJws.split(".");
  need(parts.length === 3);
  const [headerSegment, payloadSegment, signatureSegment] = parts;
  need(headerSegment === protectedHeaderSegment);

  const signature = decodeBase64Url(signatureSegment, 86);
  need(signature.length === 64);

  const payloadBytes = decodeBase64Url(payloadSegment, maxAuthorizationBytes);
  let text;
  let fields;
  try {
    text = decoder.decode(payloadBytes);
    fields = JSON.parse(text);
  } catch {
    throw new DiscoveryError("invalid_authorization");
  }
  need(Array.isArray(fields) && fields.length === 9);

  const [profile, identity, rawJwk, deviceId, memberId, devicePublicKey, scopes, issuedAt, expiresAt] = fields;
  need(profile === deskDeviceProfile);
  validateContactId(identity);
  need(identity === expectedIdentity, "identity_mismatch");
  const rootPublicKey = canonicalJwk(rawJwk);
  validateUuid(deviceId);
  validateUuid(memberId);
  validateRawEd25519Key(devicePublicKey);
  const validatedScopes = validateScopes(scopes);
  need(Number.isSafeInteger(issuedAt) && issuedAt >= 1);
  need(Number.isSafeInteger(expiresAt) && expiresAt > issuedAt && expiresAt - issuedAt <= maxLifetime);

  const canonical = JSON.stringify([
    deskDeviceProfile,
    identity,
    rootPublicKey,
    deviceId,
    memberId,
    devicePublicKey,
    validatedScopes,
    issuedAt,
    expiresAt,
  ]);
  need(canonical === text);
  need((await deriveContactId(rootPublicKey)) === identity, "identity_mismatch");

  if (options.expectedRootPublicKeyX !== undefined) {
    need(rootPublicKey.x === options.expectedRootPublicKeyX, "identity_mismatch");
  }
  if (options.requiredScope !== undefined) {
    need(validatedScopes.includes(options.requiredScope), "missing_scope");
  }

  need(issuedAt <= now + maxClockSkew, "future_authorization");
  if (!options.allowExpired) {
    need(expiresAt > now, "expired_authorization");
  }

  const key = await crypto.subtle.importKey("jwk", rootPublicKey, "Ed25519", false, ["verify"]);
  const verified = await crypto.subtle.verify(
    "Ed25519",
    key,
    signature,
    encoder.encode(`${headerSegment}.${payloadSegment}`),
  );
  need(verified, "invalid_signature");

  return {
    profile,
    identity,
    rootPublicKey,
    deviceId,
    memberId,
    devicePublicKey,
    scopes: validatedScopes,
    issuedAt,
    expiresAt,
    compactJws,
  };
}

/** Parse a `<uuid>:<uuid>` MLS leaf identity used by Freeholder OpenMLS groups. */
export function parseMlsLeafIdentity(value) {
  if (typeof value !== "string") return null;
  const parts = value.split(":");
  if (parts.length !== 2) return null;
  if (!uuidPattern.test(parts[0]) || !uuidPattern.test(parts[1])) return null;
  return { memberId: parts[0], deviceId: parts[1] };
}

/**
 * Pad an opaque ciphertext byte array to the smallest fixed delivery bucket (`1/4/16/64 KiB`).
 * Format: 4-byte big-endian uint32 payload length followed by payload bytes and zero padding.
 */
export function padEnvelopePayload(payload) {
  need(payload instanceof Uint8Array, "invalid_envelope");
  const needed = 4 + payload.length;
  const bucket = envelopeBuckets.find(size => size >= needed);
  need(bucket !== undefined, "envelope_too_large");
  const out = new Uint8Array(bucket);
  const view = new DataView(out.buffer);
  view.setUint32(0, payload.length, false);
  out.set(payload, 4);
  return out;
}

/**
 * Unpad a fixed-bucket delivery envelope and enforce exact bucket sizing and clean zero padding.
 */
export function unpadEnvelopePayload(padded) {
  need(padded instanceof Uint8Array && envelopeBuckets.includes(padded.length), "invalid_envelope");
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const length = view.getUint32(0, false);
  need(length <= padded.length - 4, "invalid_envelope");
  const expectedBucket = envelopeBuckets.find(size => size >= 4 + length);
  need(expectedBucket === padded.length, "invalid_envelope");
  for (let i = 4 + length; i < padded.length; i += 1) {
    need(padded[i] === 0, "invalid_envelope");
  }
  return padded.subarray(4, 4 + length);
}
