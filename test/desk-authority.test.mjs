// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import {
  deriveContactId,
  envelopeBuckets,
  padEnvelopePayload,
  parseMlsLeafIdentity,
  signDeskDeviceAuthorization,
  unpadEnvelopePayload,
  verifyDeskDeviceAuthorization,
} from "../public/desk-authority.mjs";
import { encodeBase64Url } from "../public/discovery.mjs";

const now = 1766800100;
const deviceId = "11111111-1111-4111-8111-1111111111aa";
const memberId = "22222222-2222-4222-8222-2222222222bb";

async function generateRoot() {
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicJwk = { crv: "Ed25519", kty: "OKP", x: jwk.x };
  const id = await deriveContactId(publicJwk);
  return { privateKey: pair.privateKey, publicJwk, id };
}

async function generateDevicePublicKey() {
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return encodeBase64Url(raw);
}

test("signs and verifies a desk device authorization bound to an fms1- root", async () => {
  const root = await generateRoot();
  const devicePublicKey = await generateDevicePublicKey();
  const jws = await signDeskDeviceAuthorization({
    privateKey: root.privateKey,
    publicJwk: root.publicJwk,
    deviceId,
    memberId,
    devicePublicKey,
    scopes: ["desk.call", "desk.message"],
    issuedAt: now - 60,
    expiresAt: now + 86400 * 90,
  });

  const verified = await verifyDeskDeviceAuthorization(jws, root.id, now, {
    expectedRootPublicKeyX: root.publicJwk.x,
    requiredScope: "desk.message",
  });
  assert.equal(verified.identity, root.id);
  assert.equal(verified.deviceId, deviceId);
  assert.equal(verified.memberId, memberId);
  assert.equal(verified.devicePublicKey, devicePublicKey);
  assert.deepEqual(verified.scopes, ["desk.call", "desk.message"]);
});

test("rejects wrong root identity, tampered device key, missing scope, and expired authorizations", async () => {
  const rootA = await generateRoot();
  const rootB = await generateRoot();
  const devicePublicKey = await generateDevicePublicKey();

  const jws = await signDeskDeviceAuthorization({
    privateKey: rootA.privateKey,
    publicJwk: rootA.publicJwk,
    deviceId,
    memberId,
    devicePublicKey,
    scopes: ["desk.message"],
    issuedAt: now - 60,
    expiresAt: now + 3600,
  });

  await assert.rejects(
    () => verifyDeskDeviceAuthorization(jws, rootB.id, now),
    { code: "identity_mismatch" },
  );

  await assert.rejects(
    () => verifyDeskDeviceAuthorization(jws, rootA.id, now, { requiredScope: "desk.call" }),
    { code: "missing_scope" },
  );

  await assert.rejects(
    () => verifyDeskDeviceAuthorization(jws, rootA.id, now + 7200),
    { code: "expired_authorization" },
  );

  const allowedExpired = await verifyDeskDeviceAuthorization(jws, rootA.id, now + 7200, { allowExpired: true });
  assert.equal(allowedExpired.deviceId, deviceId);

  // Tamper signature byte
  const parts = jws.split(".");
  const tamperedSig = (parts[2][0] === "A" ? "B" : "A") + parts[2].slice(1);
  await assert.rejects(
    () => verifyDeskDeviceAuthorization(`${parts[0]}.${parts[1]}.${tamperedSig}`, rootA.id, now),
    { code: "invalid_signature" },
  );
});

test("parses strict lowercase UUID MLS leaf identities", () => {
  assert.deepEqual(parseMlsLeafIdentity(`${memberId}:${deviceId}`), { memberId, deviceId });
  assert.equal(parseMlsLeafIdentity("not-a-uuid:123"), null);
  assert.equal(parseMlsLeafIdentity(`${memberId.toUpperCase()}:${deviceId}`), null);
});

test("pads and unpads delivery envelopes to exact 1/4/16/64 KiB buckets and rejects malformed bytes", () => {
  for (const size of [0, 17, 1020, 1021, 4092, 16380, 65532]) {
    const payload = crypto.getRandomValues(new Uint8Array(size));
    const padded = padEnvelopePayload(payload);
    assert.ok(envelopeBuckets.includes(padded.length));
    const recovered = unpadEnvelopePayload(padded);
    assert.deepEqual(recovered, payload);
  }

  assert.throws(() => padEnvelopePayload(new Uint8Array(65533)), { code: "envelope_too_large" });

  // Non-zero trailing pad byte must fail closed
  const padded = padEnvelopePayload(new Uint8Array([1, 2, 3]));
  padded[padded.length - 1] = 1;
  assert.throws(() => unpadEnvelopePayload(padded), { code: "invalid_envelope" });

  // Oversized bucket for small payload must fail closed
  const wrongBucket = new Uint8Array(4096);
  new DataView(wrongBucket.buffer).setUint32(0, 10, false);
  assert.throws(() => unpadEnvelopePayload(wrongBucket), { code: "invalid_envelope" });
});
