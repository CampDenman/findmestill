// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import {
  decapsulateOhttpRequest,
  decapsulateOhttpResponse,
  encapsulateOhttpRequest,
  encapsulateOhttpResponse,
  generateOhttpGatewayKeyPair,
} from "../public/ohttp.mjs";

test("OHTTP request and response round-trip hides plaintext from relay and rejects tampering", async () => {
  const gateway = await generateOhttpGatewayKeyPair(7);
  const { encapsulatedRequest, clientContext } = await encapsulateOhttpRequest(gateway.publicKeyConfig, {
    method: "POST",
    path: "/api/findmestill/mailbox/envelopes",
    headers: { authorization: "Bearer secret-capability-token", "content-type": "application/json" },
    body: JSON.stringify({ kind: "application", paddedCiphertext: "AAAA" }),
  });

  // Relay sees opaque binary bytes with zero plaintext request path, headers, or body.
  const asLatin1 = Buffer.from(encapsulatedRequest).toString("latin1");
  assert.equal(asLatin1.includes("secret-capability-token"), false);
  assert.equal(asLatin1.includes("/api/findmestill/mailbox/envelopes"), false);

  // Wrong keyId fails closed.
  await assert.rejects(
    decapsulateOhttpRequest(gateway.privateKey, 8, encapsulatedRequest),
    /unknown_key_id/,
  );

  // Tampered ciphertext fails closed.
  const tampered = new Uint8Array(encapsulatedRequest);
  tampered[tampered.length - 1] ^= 0xff;
  await assert.rejects(
    decapsulateOhttpRequest(gateway.privateKey, 7, tampered),
    /decryption_failed/,
  );

  // Gateway decapsulates cleanly and encapsulates encrypted response.
  const { request, serverContext } = await decapsulateOhttpRequest(gateway.privateKey, 7, encapsulatedRequest);
  assert.equal(request.method, "POST");
  assert.equal(request.path, "/api/findmestill/mailbox/envelopes");
  assert.equal(request.headers.find(([k]) => k === "authorization")?.[1], "Bearer secret-capability-token");
  assert.equal(new TextDecoder().decode(request.body), JSON.stringify({ kind: "application", paddedCiphertext: "AAAA" }));

  const encapsulatedResponse = await encapsulateOhttpResponse(serverContext, {
    status: 201,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ seq: 3, state: "sent" }),
  });
  assert.equal(Buffer.from(encapsulatedResponse).toString("latin1").includes('"seq":3'), false);

  // Client decapsulates response cleanly.
  const response = await decapsulateOhttpResponse(clientContext, encapsulatedResponse);
  assert.equal(response.status, 201);
  assert.equal(new TextDecoder().decode(response.body), JSON.stringify({ seq: 3, state: "sent" }));
});
