// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { exportRecoveryVault, importRecoveryVault } from "../public/recovery-vault.mjs";

const fixture = JSON.parse(await readFile(new URL("../public/fixtures/discovery-v0.1.json", import.meta.url), "utf8"));
const now = fixture.movedTime;

function sampleVault(overrides = {}) {
  return {
    v: 1,
    createdAt: now,
    historyPolicy: "30d",
    pins: [[fixture.contactId, fixture.moved[1]]],
    threads: [
      {
        threadId: "11111111-1111-4111-8111-1111111111aa",
        identity: fixture.contactId,
        guestWriteCapability: "opaque-write-cap",
        guestReadCapability: "opaque-read-cap",
        mlsEpoch: 2,
        excludeHistory: false,
      },
      {
        threadId: "22222222-2222-4222-8222-2222222222bb",
        identity: fixture.contactId,
        excludeHistory: true,
      },
    ],
    history: [
      {
        threadId: "11111111-1111-4111-8111-1111111111aa",
        seq: 2,
        sender: "guest",
        body: "See you Friday!",
        createdAt: "2026-12-28T00:00:00.000Z",
      },
    ],
    ...overrides,
  };
}

test("exports and restores a Recovery Vault v1 with an unsynced fmsvault1- code and rejects wrong codes or tampering", async () => {
  const payload = sampleVault();
  const { file, code } = await exportRecoveryVault(payload, { now });
  assert.match(code, /^fmsvault1-[A-Za-z0-9_-]{43}$/);

  const restored = await importRecoveryVault(file, { code, now });
  assert.deepEqual(restored, payload);

  // Wrong code must fail closed
  const { code: otherCode } = await exportRecoveryVault(payload, { now });
  await assert.rejects(() => importRecoveryVault(file, { code: otherCode, now }), { code: "invalid_vault" });

  // Tampered ciphertext must fail closed
  const tampered = new Uint8Array(file);
  tampered[tampered.length - 1] ^= 0xff;
  await assert.rejects(() => importRecoveryVault(tampered, { code, now }), { code: "invalid_vault" });
});

test("exports and restores a Recovery Vault v1 wrapped with a 32-byte WebAuthn Passkey PRF output", async () => {
  const prfOutput = crypto.getRandomValues(new Uint8Array(32));
  const wrongPrf = crypto.getRandomValues(new Uint8Array(32));
  const payload = sampleVault();

  const { file, code } = await exportRecoveryVault(payload, { now, prfOutput });
  assert.equal(code, null);

  const restored = await importRecoveryVault(file, { prfOutput, now });
  assert.deepEqual(restored, payload);

  await assert.rejects(() => importRecoveryVault(file, { prfOutput: wrongPrf, now }), { code: "invalid_vault" });
});

test("enforces historyPolicy=none and per-thread excludeHistory=true strictly", async () => {
  await assert.rejects(
    () => exportRecoveryVault(sampleVault({ historyPolicy: "none" }), { now }),
    { code: "history_policy_violation" },
  );

  await assert.rejects(
    () => exportRecoveryVault(
      sampleVault({
        history: [
          {
            threadId: "22222222-2222-4222-8222-2222222222bb",
            seq: 1,
            sender: "guest",
            body: "Should not be backed up",
            createdAt: "2026-12-28T00:00:00.000Z",
          },
        ],
      }),
      { now },
    ),
    { code: "history_policy_violation" },
  );
});
