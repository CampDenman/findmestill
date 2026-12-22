// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { exportBook, importBook, maxBookBytes } from "../public/contact-book.mjs";

const v = JSON.parse(await readFile(new URL("../public/fixtures/discovery-predecessor-v0.1.json", import.meta.url)));
const records = [[v.contactId, v.pin]];

test("a contact book can restore an expired identity pin using its separate recovery code", async () => {
  const { file, code } = await exportBook(records, v.now);
  assert.deepEqual(await importBook(file, code, v.now + 86400), records);
  const stored = Buffer.from(file);
  for (const text of [code, v.pin, v.contactId, "studio.example"]) assert.equal(stored.includes(text), false);
});

test("each export has a distinct random key and rejects a mismatched code or changed file", async () => {
  const first = await exportBook(records, v.now);
  const second = await exportBook(records, v.now);
  assert.notEqual(first.code, second.code);
  assert.notDeepEqual(first.file, second.file);
  await assert.rejects(importBook(first.file, second.code, v.now));
  const changed = first.file.slice();
  changed[changed.length - 1] ^= 1;
  await assert.rejects(importBook(changed, first.code, v.now));
  await assert.rejects(importBook(first.file.slice(0, -1), first.code, v.now));
});

test("rejects oversized files, empty or duplicate lists, and unverified records", async () => {
  await assert.rejects(importBook(new Uint8Array(maxBookBytes + 1), "", v.now));
  for (const list of [[], [...records, ...records], [[v.contactId, "invalid"]]]) {
    await assert.rejects(exportBook(list, v.now));
  }
});

test("independent Python AES-GCM fixture opens with the published bytes and recovery code", async () => {
  const vector = JSON.parse(await readFile(new URL("../public/fixtures/contact-book-v1.json", import.meta.url)));
  assert.deepEqual(await importBook(Buffer.from(vector.base64, "base64"), vector.code, v.now), records);
});

test("rejects non-canonical recovery codes and UTF-8 BOM payloads inside encrypted books", async () => {
  const { file, code } = await exportBook(records, v.now);
  // Flip trailing base64url padding bits (43rd char not in [AEIMQUYcgkosw048]).
  await assert.rejects(importBook(file, code.slice(0, -1) + "B", v.now), { code: "invalid_code" });

  // Encrypt a UTF-8 BOM-prefixed JSON payload with a valid key and confirm strict rejection.
  const raw = new Uint8Array(32).fill(7);
  const validCode = "fmsbook1-" + Buffer.from(raw).toString("base64url");
  const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
  const magic = new TextEncoder().encode("findmestill.contact-book.v1\n");
  const iv = new Uint8Array(12).fill(9);
  const bomPayload = new TextEncoder().encode("\uFEFF" + JSON.stringify(records));
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: magic }, key, bomPayload));
  const framed = new Uint8Array(magic.length + iv.length + encrypted.length);
  framed.set(magic);
  framed.set(iv, magic.length);
  framed.set(encrypted, magic.length + iv.length);
  await assert.rejects(importBook(framed, validCode, v.now), { code: "invalid_book" });
});
