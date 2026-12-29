// SPDX-License-Identifier: Apache-2.0
// FindMeStill Phase 3 Always-Relayed E2EE Calls (`findmestill-call-v0.1`).
// Pure Web Crypto, zero runtime dependencies. Generates opaque room/seat IDs,
// ratchets per-generation AES-256-GCM media keys via HKDF-SHA256, and signs/verifies
// call control messages carried inside an OpenMLS group.

import { decodeBase64Url, encodeBase64Url, maxClockSkew } from "./discovery.mjs";

export const callProfile = "findmestill-call-v0.1";
export const allowedCallKinds = Object.freeze(["call-invite", "call-rekey", "call-end"]);
export const maxCallGeneration = 1_000_000;

const encoder = new TextEncoder();
const roomPattern = /^fms-call-[A-Za-z0-9_-]{12,84}$/;
const seatPattern = /^seat-[A-Za-z0-9_-]{12,64}$/;
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const hkdfSalt = encoder.encode("findmestill.call.v0.1.salt");

export class CallE2eeError extends Error {
  constructor(code, message = code) {
    super(message);
    this.name = "CallE2eeError";
    this.code = code;
  }
}

function need(condition, code = "invalid_call_control") {
  if (!condition) throw new CallE2eeError(code);
}

/** Generate a 256-bit random call media root key as canonical unpadded base64url. */
export function generateCallMediaKey() {
  return encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

/** Generate a cryptographically random opaque LiveKit room name (`fms-call-...`). */
export function createOpaqueCallRoom() {
  return `fms-call-${encodeBase64Url(crypto.getRandomValues(new Uint8Array(24)))}`;
}

/** Generate a cryptographically random opaque LiveKit seat identity (`seat-...`). */
export function createOpaqueCallSeat() {
  return `seat-${encodeBase64Url(crypto.getRandomValues(new Uint8Array(18)))}`;
}

/** Validate an opaque room name; rejects thread IDs, user IDs, or short strings. */
export function validateOpaqueCallRoom(room) {
  need(typeof room === "string" && roomPattern.test(room), "invalid_room");
  return room;
}

/** Validate an opaque seat identity; rejects userId:deviceId or display names. */
export function validateOpaqueCallSeat(seat) {
  need(typeof seat === "string" && seatPattern.test(seat), "invalid_seat");
  return seat;
}

/**
 * Derive a 32-byte AES-256-GCM frame key for a specific call key generation using
 * HKDF-SHA256 with strict domain separation so rekeys never reuse frame key material.
 */
export async function deriveCallGenerationKey(rootMediaKeyB64Url, generation) {
  need(typeof rootMediaKeyB64Url === "string" && rootMediaKeyB64Url.length === 43, "invalid_media_key");
  need(Number.isSafeInteger(generation) && generation >= 1 && generation <= maxCallGeneration, "invalid_generation");
  const rootBytes = decodeBase64Url(rootMediaKeyB64Url, 43);
  need(rootBytes.length === 32, "invalid_media_key");
  const info = new Uint8Array(30);
  info.set(encoder.encode("findmestill.call.v0.1.gen:"), 0);
  new DataView(info.buffer).setUint32(26, generation, false);
  const ikm = await crypto.subtle.importKey("raw", rootBytes, "HKDF", false, ["deriveBits"]);
  try {
    const bits = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: hkdfSalt, info },
      ikm,
      256,
    );
    return new Uint8Array(bits);
  } finally {
    rootBytes.fill(0);
  }
}

function canonicalControlStatement(fields) {
  return encoder.encode(
    JSON.stringify([
      callProfile,
      fields.threadId,
      fields.kind,
      fields.room,
      fields.generation,
      fields.mediaKey,
      fields.issuedAt,
      fields.senderKey,
    ]),
  );
}

/** Sign an in-MLS private call control message (`call-invite`, `call-rekey`, or `call-end`). */
export async function signCallControl({
  signingPrivateKey,
  senderKey,
  threadId,
  kind,
  room,
  generation,
  mediaKey = null,
  issuedAt = Math.floor(Date.now() / 1_000),
}) {
  need(typeof threadId === "string" && uuidPattern.test(threadId), "invalid_thread");
  need(typeof kind === "string" && allowedCallKinds.includes(kind), "invalid_kind");
  validateOpaqueCallRoom(room);
  need(Number.isSafeInteger(generation) && generation >= 1 && generation <= maxCallGeneration, "invalid_generation");
  need(Number.isSafeInteger(issuedAt) && issuedAt >= 1, "invalid_clock");
  need(typeof senderKey === "string" && senderKey.length === 43 && decodeBase64Url(senderKey, 43).length === 32, "invalid_sender");
  if (kind === "call-end") {
    need(mediaKey === null, "invalid_media_key");
  } else {
    need(typeof mediaKey === "string" && mediaKey.length === 43 && decodeBase64Url(mediaKey, 43).length === 32, "invalid_media_key");
  }

  const fields = { threadId, kind, room, generation, mediaKey, issuedAt, senderKey };
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", signingPrivateKey, canonicalControlStatement(fields)));
  need(sig.length === 64, "invalid_signature");
  return {
    v: callProfile,
    ...fields,
    sig: encodeBase64Url(sig),
  };
}

/** Verify a signed in-MLS private call control message against the expected thread and sender key. */
export async function verifyCallControl(
  control,
  { expectedThreadId, expectedSenderKey, now = Math.floor(Date.now() / 1_000) },
) {
  need(control && typeof control === "object" && !Array.isArray(control));
  need(control.v === callProfile);
  need(typeof expectedThreadId === "string" && uuidPattern.test(expectedThreadId), "invalid_thread");
  need(control.threadId === expectedThreadId, "thread_mismatch");
  need(typeof control.kind === "string" && allowedCallKinds.includes(control.kind), "invalid_kind");
  validateOpaqueCallRoom(control.room);
  need(Number.isSafeInteger(control.generation) && control.generation >= 1 && control.generation <= maxCallGeneration, "invalid_generation");
  need(Number.isSafeInteger(now) && now >= 1, "invalid_clock");
  need(Number.isSafeInteger(control.issuedAt) && control.issuedAt >= 1 && control.issuedAt <= now + maxClockSkew, "future_control");
  need(typeof control.senderKey === "string" && control.senderKey.length === 43 && decodeBase64Url(control.senderKey, 43).length === 32, "invalid_sender");
  if (expectedSenderKey !== undefined) {
    need(control.senderKey === expectedSenderKey, "sender_mismatch");
  }
  if (control.kind === "call-end") {
    need(control.mediaKey === null, "invalid_media_key");
  } else {
    need(typeof control.mediaKey === "string" && control.mediaKey.length === 43 && decodeBase64Url(control.mediaKey, 43).length === 32, "invalid_media_key");
  }
  const sig = decodeBase64Url(control.sig, 86);
  need(sig.length === 64, "invalid_signature");

  const key = await crypto.subtle.importKey(
    "jwk",
    { crv: "Ed25519", kty: "OKP", x: control.senderKey },
    "Ed25519",
    false,
    ["verify"],
  );
  const ok = await crypto.subtle.verify(
    "Ed25519",
    key,
    sig,
    canonicalControlStatement({
      threadId: control.threadId,
      kind: control.kind,
      room: control.room,
      generation: control.generation,
      mediaKey: control.mediaKey,
      issuedAt: control.issuedAt,
      senderKey: control.senderKey,
    }),
  );
  need(ok, "invalid_signature");
  return {
    v: callProfile,
    threadId: control.threadId,
    kind: control.kind,
    room: control.room,
    generation: control.generation,
    mediaKey: control.mediaKey,
    issuedAt: control.issuedAt,
    senderKey: control.senderKey,
  };
}
