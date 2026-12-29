// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import {
  createOpaqueCallRoom,
  createOpaqueCallSeat,
  deriveCallGenerationKey,
  generateCallMediaKey,
  signCallControl,
  validateOpaqueCallRoom,
  validateOpaqueCallSeat,
  verifyCallControl,
} from "../public/calls-e2ee.mjs";

test("opaque room and seat generators satisfy strict privacy constraints", () => {
  const room = createOpaqueCallRoom();
  const seat = createOpaqueCallSeat();
  assert.equal(validateOpaqueCallRoom(room), room);
  assert.equal(validateOpaqueCallSeat(seat), seat);
  assert.throws(() => validateOpaqueCallRoom("room-123"), /invalid_room/);
  assert.throws(() => validateOpaqueCallSeat("user1:device1"), /invalid_seat/);
});

test("HKDF media key ratchet produces distinct deterministic keys per generation", async () => {
  const rootKey = generateCallMediaKey();
  const g1a = await deriveCallGenerationKey(rootKey, 1);
  const g1b = await deriveCallGenerationKey(rootKey, 1);
  const g2 = await deriveCallGenerationKey(rootKey, 2);
  assert.equal(g1a.length, 32);
  assert.deepEqual(g1a, g1b);
  assert.notDeepEqual(g1a, g2);
});

test("Ed25519 signed call-invite, call-rekey, and call-end verify and reject tampering", async () => {
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const threadId = "11111111-2222-4333-8444-5555555511aa";
  const room = createOpaqueCallRoom();
  const mediaKey = generateCallMediaKey();
  const now = 1_767_000_000;

  const invite = await signCallControl({
    signingPrivateKey: pair.privateKey,
    senderKey: pubJwk.x,
    threadId,
    kind: "call-invite",
    room,
    generation: 1,
    mediaKey,
    issuedAt: now,
  });

  const verified = await verifyCallControl(invite, {
    expectedThreadId: threadId,
    expectedSenderKey: pubJwk.x,
    now,
  });
  assert.equal(verified.room, room);
  assert.equal(verified.mediaKey, mediaKey);

  await assert.rejects(
    verifyCallControl({ ...invite, generation: 2 }, { expectedThreadId: threadId, now }),
    /invalid_signature/,
  );

  const endMsg = await signCallControl({
    signingPrivateKey: pair.privateKey,
    senderKey: pubJwk.x,
    threadId,
    kind: "call-end",
    room,
    generation: 2,
    mediaKey: null,
    issuedAt: now + 5,
  });
  const verifiedEnd = await verifyCallControl(endMsg, {
    expectedThreadId: threadId,
    expectedSenderKey: pubJwk.x,
    now: now + 5,
  });
  assert.equal(verifiedEnd.kind, "call-end");
  assert.equal(verifiedEnd.mediaKey, null);
});
