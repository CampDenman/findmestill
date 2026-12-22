// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createSite } from "../server.mjs";

async function startServer(t, root) {
  const server = createSite(root).listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return { server, origin: `http://127.0.0.1:${server.address().port}` };
}

test("server sets strict security headers, /healthz, and 405 on unsupported methods", async t => {
  const root = await mkdtemp(join(tmpdir(), "findmestill-server-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(join(root, "index.html"), "<!doctype html><html><body>ok</body></html>");
  await mkdir(join(root, "cards"));
  await writeFile(join(root, "cards/desk.json"), '["card"]');
  const { server, origin } = await startServer(t, root);

  assert.equal(server.headersTimeout, 10_000);
  assert.equal(server.requestTimeout, 15_000);
  assert.equal(server.maxHeadersCount, 64);

  const health = await fetch(origin + "/healthz");
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), { ok: true });
  assert.equal(health.headers.get("x-content-type-options"), "nosniff");
  assert.equal(health.headers.get("x-frame-options"), "DENY");
  assert.equal(health.headers.get("cross-origin-resource-policy"), "same-origin");

  const home = await fetch(origin + "/");
  assert.equal(home.status, 200);
  assert.equal(home.headers.get("cross-origin-opener-policy"), "same-origin");
  assert.equal(home.headers.get("cross-origin-resource-policy"), "same-origin");
  assert.match(home.headers.get("content-security-policy"), /frame-ancestors 'none'/);

  // Shared links with harmless tracking query strings still serve the HTML app.
  const homeWithQuery = await fetch(origin + "/?utm_source=announcement");
  assert.equal(homeWithQuery.status, 200);

  // Static assets still reject query strings.
  const cardWithQuery = await fetch(origin + "/cards/desk.json?cachebust=1");
  assert.equal(cardWithQuery.status, 404);

  const card = await fetch(origin + "/cards/desk.json");
  assert.equal(card.status, 200);
  assert.equal(card.headers.get("access-control-allow-origin"), "*");
  assert.equal(card.headers.get("cross-origin-resource-policy"), "cross-origin");

  const post = await fetch(origin + "/", { method: "POST" });
  assert.equal(post.status, 405);
  assert.equal(post.headers.get("allow"), "GET, HEAD");
});

test("server rejects dotfiles, traversal, directory targets, and symlink escapes outside root", async t => {
  const outer = await mkdtemp(join(tmpdir(), "findmestill-outer-"));
  t.after(() => rm(outer, { recursive: true, force: true }));
  const root = join(outer, "site");
  const secret = join(outer, "secret.json");
  await mkdir(join(root, "cards"), { recursive: true });
  await mkdir(join(root, "cards/subdir.json"));
  await writeFile(secret, '{"secret":true}');
  await writeFile(join(root, "cards/.hidden.json"), '{"hidden":true}');
  await symlink(secret, join(root, "cards/escape.json"));
  const { origin } = await startServer(t, root);

  for (const path of [
    "/cards/.hidden.json",
    "/cards/..json",
    "/cards/a..b.json",
    "/cards/escape.json",
    "/cards/subdir.json",
    "/cards/%2e%2e/secret.json",
  ]) {
    const res = await fetch(origin + path);
    assert.equal(res.status, 404, `Expected 404 for ${path}, got ${res.status}`);
  }

  // Raw HTTP request with protocol-relative path returns 400.
  const port = Number(new URL(origin).port);
  const rawStatus = await new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: "//evil.example/index.html" }, res => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on("error", reject);
    req.end();
  });
  assert.equal(rawStatus, 400);
});
