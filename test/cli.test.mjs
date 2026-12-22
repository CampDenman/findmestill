// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const cli = (...args) => execFileSync(process.execPath, ["client.mjs", ...args], {
  encoding: "utf8",
  stdio: ["ignore", "pipe", "pipe"],
});

test("CLI supports --help, --version, keygen 0600 no-overwrite, issue, verify, and inspect", async t => {
  const work = await mkdtemp(join(tmpdir(), "findmestill-cli-"));
  t.after(() => rm(work, { recursive: true, force: true }));

  assert.match(cli("--help"), /findmestill 1\.0\.0/);
  assert.equal(cli("--version").trim(), "1.0.0");

  const pem = join(work, "root.pem");
  const otherPem = join(work, "other.pem");
  cli("keygen", pem);
  cli("keygen", otherPem);
  assert.equal((await stat(pem)).mode & 0o777, 0o600);
  assert.throws(() => cli("keygen", pem));

  const primary = "https://studio.example/cards/desk.json";
  const backup = "https://backup.example/cards/desk.json";
  const initialJson = cli("issue", pem, primary, "86400", "-", backup);
  const initialPath = join(work, "initial.json");
  await writeFile(initialPath, initialJson);

  const inspected = JSON.parse(cli("inspect", initialPath));
  assert.equal(inspected.revisions, 1);
  assert.equal(inspected.head.primary, primary);
  assert.deepEqual(inspected.head.backups, [backup]);
  assert.equal(inspected.head.expired, false);
  assert.equal(inspected.head.shareLink, `${primary}#${inspected.id}`);

  const verified = JSON.parse(cli("verify", inspected.id, initialPath));
  assert.equal(verified.revision, 1);

  // Refuses wrong root key when issuing a successor.
  assert.throws(() => cli("issue", otherPem, "https://moved.example/cards/desk.json", "86400", initialPath, backup));

  // Refuses TTL above maxLifetime.
  assert.throws(() => cli("issue", pem, primary, String(367 * 86400), "-"));

  // Refuses raw chain array passed to refresh.
  assert.throws(() => cli("refresh", initialPath));
});
