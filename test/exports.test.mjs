// SPDX-License-Identifier: Apache-2.0
// Verify every package.json subpath export matches its TypeScript declaration 1-to-1.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

function declaredValueExports(dts) {
  const names = new Set();
  for (const match of dts.matchAll(/^export\s+(?:const|function|class)\s+([A-Za-z0-9_]+)/gm)) {
    names.add(match[1]);
  }
  return [...names].sort();
}

test("every package.json subpath runtime export matches its .d.ts declarations exactly", async () => {
  const discoveryDts = await readFile(new URL("../types/discovery.d.ts", import.meta.url), "utf8");
  const expectedBySubpath = {
    ".": declaredValueExports(discoveryDts),
    "./discovery": declaredValueExports(discoveryDts),
    "./discovery-v1.1": declaredValueExports(await readFile(new URL("../types/discovery-v1.1.d.ts", import.meta.url), "utf8")),
    "./contact-book": declaredValueExports(await readFile(new URL("../types/contact-book.d.ts", import.meta.url), "utf8")),
    "./recovery-vault": declaredValueExports(await readFile(new URL("../types/recovery-vault.d.ts", import.meta.url), "utf8")),
    "./desk-authority": declaredValueExports(await readFile(new URL("../types/desk-authority.d.ts", import.meta.url), "utf8")),
    "./calls-e2ee": declaredValueExports(await readFile(new URL("../types/calls-e2ee.d.ts", import.meta.url), "utf8")),
    "./ohttp": declaredValueExports(await readFile(new URL("../types/ohttp.d.ts", import.meta.url), "utf8")),
    "./publish-page": declaredValueExports(await readFile(new URL("../types/publish-page.d.ts", import.meta.url), "utf8")),
    "./server": declaredValueExports(await readFile(new URL("../types/server.d.ts", import.meta.url), "utf8")),
  };

  for (const [subpath, target] of Object.entries(pkg.exports)) {
    assert.ok(expectedBySubpath[subpath], `Unexpected export subpath: ${subpath}`);
    const mod = await import(new URL("../" + target.default, import.meta.url));
    const runtimeExports = Object.keys(mod).sort();
    assert.deepEqual(runtimeExports, expectedBySubpath[subpath], `Mismatch on subpath ${subpath}`);
  }

  // Confirm cross-module exports do not leak into the root entry point or browser declarations.
  const root = await import(new URL("../" + pkg.exports["."].default, import.meta.url));
  assert.equal("exportBook" in root, false);
  assert.equal("createSite" in root, false);
  assert.equal(discoveryDts.includes("node:http"), false);
  assert.equal((await readFile(new URL("../types/contact-book.d.ts", import.meta.url), "utf8")).includes("node:http"), false);
  assert.equal((await readFile(new URL("../types/desk-authority.d.ts", import.meta.url), "utf8")).includes("node:http"), false);
  assert.equal((await readFile(new URL("../types/discovery-v1.1.d.ts", import.meta.url), "utf8")).includes("node:http"), false);
  assert.equal((await readFile(new URL("../types/recovery-vault.d.ts", import.meta.url), "utf8")).includes("node:http"), false);
  assert.equal((await readFile(new URL("../types/calls-e2ee.d.ts", import.meta.url), "utf8")).includes("node:http"), false);
  assert.equal((await readFile(new URL("../types/ohttp.d.ts", import.meta.url), "utf8")).includes("node:http"), false);
});
