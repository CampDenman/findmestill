// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import { deriveContactId } from "../public/desk-authority.mjs";
import { encodeBase64Url } from "../public/discovery.mjs";
import {
  selectDiscoveryV11,
  signGovernanceEvent,
  signLocatorRecord,
  verifyGovernanceChain,
  verifyLocatorRecord,
} from "../public/discovery-v1.1.mjs";

const now = 1766800100;

async function genKey() {
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicJwk = { crv: "Ed25519", kty: "OKP", x: jwk.x };
  const identity = await deriveContactId(publicJwk);
  return { privateKey: pair.privateKey, publicJwk, identity };
}

test("Discovery v1.1 delegates bounded operational keys, supports unbounded sequence renewals (>64), and blocks unauthorized moves", async () => {
  const root = await genKey();
  const op = await genKey();
  const guardian1 = await genKey();
  const guardian2 = await genKey();
  const pqHash = encodeBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("mldsa65-pub"))));

  const ev1 = await signGovernanceEvent({
    rootPrivateKey: root.privateKey,
    rootPublicJwk: root.publicJwk,
    revision: 1,
    issuedAt: now - 300,
    kind: "genesis",
  });
  const ev2 = await signGovernanceEvent({
    rootPrivateKey: root.privateKey,
    rootPublicJwk: root.publicJwk,
    revision: 2,
    previousJws: ev1,
    issuedAt: now - 200,
    kind: "delegate",
    details: {
      opKey: op.publicJwk.x,
      scopes: ["renew", "transport"],
      notBefore: now - 200,
      expiresAt: now + 86400 * 180,
    },
  });
  const ev3 = await signGovernanceEvent({
    rootPrivateKey: root.privateKey,
    rootPublicJwk: root.publicJwk,
    revision: 3,
    previousJws: ev2,
    issuedAt: now - 150,
    kind: "pq-commit",
    details: { alg: "ML-DSA-65", publicKeySha256: pqHash },
  });
  const ev4 = await signGovernanceEvent({
    rootPrivateKey: root.privateKey,
    rootPublicJwk: root.publicJwk,
    revision: 4,
    previousJws: ev3,
    issuedAt: now - 100,
    kind: "recovery-policy",
    details: { delaySeconds: 7 * 86400, guardians: [guardian1.identity, guardian2.identity], threshold: 2 },
  });

  const gov = await verifyGovernanceChain([ev1, ev2, ev3, ev4], root.identity, now);
  assert.equal(gov.events.length, 4);
  assert.equal(gov.pqCommit?.publicKeySha256, pqHash);
  assert.equal(gov.recoveryPolicy?.threshold, 2);
  const delegationDigest = gov.events[1].digest;

  // Initial locator (sequence 1) signed by operational key
  const loc1 = await signLocatorRecord({
    signingPrivateKey: op.privateKey,
    identity: root.identity,
    delegationDigest,
    sequence: 1,
    issuedAt: now - 60,
    expiresAt: now + 86400 * 30,
    primary: `https://studio.example/api/findmestill/discovery-v1.1/${root.identity}`,
    backups: [`https://backup.example/cards/${root.identity}.json`],
    endpoints: {
      bundle: `https://studio.example/api/findmestill/desk/${root.identity}/bundle`,
      mailbox: "https://studio.example/api/findmestill/mailbox",
    },
  });

  const initial = await selectDiscoveryV11(root.identity, [{ idChain: [ev1, ev2, ev3, ev4], locator: loc1 }], { now });
  assert.equal(initial.locator.sequence, 1);

  // Unbounded auto-renewal far past v0.1's 64-revision cap (sequence 1000!)
  const loc1000 = await signLocatorRecord({
    signingPrivateKey: op.privateKey,
    identity: root.identity,
    delegationDigest,
    sequence: 1000,
    issuedAt: now - 10,
    expiresAt: now + 86400 * 30,
    primary: `https://studio.example/api/findmestill/discovery-v1.1/${root.identity}`,
    backups: [`https://backup.example/cards/${root.identity}.json`],
    endpoints: {
      bundle: `https://studio.example/api/findmestill/desk/${root.identity}/bundle`,
      mailbox: "https://studio.example/api/findmestill/mailbox",
    },
  });
  const renewed = await selectDiscoveryV11(
    root.identity,
    [{ idChain: [ev1, ev2, ev3, ev4], locator: loc1000 }],
    { pin: initial.pin, now },
  );
  assert.equal(renewed.locator.sequence, 1000);

  // Compromised operational key WITHOUT "move" scope MUST be blocked from redirecting primary!
  const unauthorizedMove = await signLocatorRecord({
    signingPrivateKey: op.privateKey,
    identity: root.identity,
    delegationDigest,
    sequence: 1001,
    issuedAt: now - 5,
    expiresAt: now + 86400 * 30,
    primary: `https://evil.example/api/findmestill/discovery-v1.1/${root.identity}`,
  });
  await assert.rejects(
    () => selectDiscoveryV11(
      root.identity,
      [{ idChain: [ev1, ev2, ev3, ev4], locator: unauthorizedMove }],
      { pin: renewed.pin, now },
    ),
    { code: "unauthorized_move" },
  );

  // Same-sequence conflicting locator MUST fail closed with conflict!
  const forkedLoc1000 = await signLocatorRecord({
    signingPrivateKey: op.privateKey,
    identity: root.identity,
    delegationDigest,
    sequence: 1000,
    issuedAt: now - 5,
    expiresAt: now + 86400 * 29,
    primary: `https://studio.example/api/findmestill/discovery-v1.1/${root.identity}`,
  });
  await assert.rejects(
    () => selectDiscoveryV11(
      root.identity,
      [{ idChain: [ev1, ev2, ev3, ev4], locator: forkedLoc1000 }],
      { pin: renewed.pin, now },
    ),
    { code: "conflict" },
  );

  // Root-signed domain move succeeds cleanly!
  const rootMove = await signLocatorRecord({
    signingPrivateKey: root.privateKey,
    identity: root.identity,
    delegationDigest: null,
    sequence: 1001,
    issuedAt: now,
    expiresAt: now + 86400 * 365,
    primary: `https://newhome.example/api/findmestill/discovery-v1.1/${root.identity}`,
    previousPrimary: `https://studio.example/api/findmestill/discovery-v1.1/${root.identity}`,
  });
  const moved = await selectDiscoveryV11(
    root.identity,
    [{ idChain: [ev1, ev2, ev3, ev4], locator: rootMove }],
    { pin: renewed.pin, now },
  );
  assert.equal(moved.locator.primary, `https://newhome.example/api/findmestill/discovery-v1.1/${root.identity}`);
  assert.equal(moved.locator.signedByRoot, true);

  // Revoking the operational key immediately invalidates locators signed under it!
  const ev5 = await signGovernanceEvent({
    rootPrivateKey: root.privateKey,
    rootPublicJwk: root.publicJwk,
    revision: 5,
    previousJws: ev4,
    issuedAt: now,
    kind: "revoke",
    details: { delegationDigest },
  });
  const govRevoked = await verifyGovernanceChain([ev1, ev2, ev3, ev4, ev5], root.identity, now);
  await assert.rejects(
    () => verifyLocatorRecord(loc1000, govRevoked, now),
    { code: "revoked_delegation" },
  );
});
