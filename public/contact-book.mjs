// SPDX-License-Identifier: Apache-2.0
// FindMeStill Contact Book v1 — authenticated AES-256-GCM offline contact backup.

import { encodeBase64Url, maxRecords, verifyCard } from "./discovery.mjs";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const magic = encoder.encode("findmestill.contact-book.v1\n");
export const maxBookBytes = 8 * 1024 * 1024;
export const maxContacts = 2048;
const ivBytes = 12;
const tagBytes = 16;

export class ContactBookError extends Error {
  constructor(code, message = code) {
    super(message);
    this.name = "ContactBookError";
    this.code = code;
  }
}

function codeFor(bytes) {
  return "fmsbook1-" + encodeBase64Url(bytes);
}

async function importCodeKey(code, usage) {
  if (typeof code !== "string" || code.length !== 52 || !/^fmsbook1-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(code)) {
    throw new ContactBookError("invalid_code", "Invalid recovery code");
  }
  const binary = atob(code.slice(9).replaceAll("-", "+").replaceAll("_", "/"));
  const raw = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) raw[i] = binary.charCodeAt(i);
  try {
    if (raw.length !== 32 || codeFor(raw) !== code) {
      throw new ContactBookError("invalid_code", "Invalid recovery code");
    }
    return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, [usage]);
  } finally {
    raw.fill(0);
  }
}

async function checkRecords(records, now) {
  if (!Array.isArray(records) || records.length === 0 || records.length > maxContacts) {
    throw new ContactBookError("invalid_contact_count", "Invalid contact count");
  }
  const seen = new Set();
  for (const record of records) {
    if (!Array.isArray(record) || record.length !== 2 || seen.has(record[0])) {
      throw new ContactBookError("invalid_contact_entry", "Invalid contact entry");
    }
    const [id, jws] = record;
    const card = await verifyCard(jws, id, now); // Expired pins can authenticate successors.
    if (card.revision > maxRecords) {
      throw new ContactBookError("revision_limit_exceeded", "Revision exceeds the discovery history limit");
    }
    seen.add(id);
  }
  return records;
}

export async function exportBook(records, now) {
  await checkRecords(records, now);
  const plain = encoder.encode(JSON.stringify(records));
  try {
    if (plain.length + magic.length + ivBytes + tagBytes > maxBookBytes) {
      throw new ContactBookError("book_too_large", "Contact book is too large");
    }
    const raw = crypto.getRandomValues(new Uint8Array(32));
    let code;
    let key;
    try {
      code = codeFor(raw);
      key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
    } finally {
      raw.fill(0);
    }
    const iv = crypto.getRandomValues(new Uint8Array(ivBytes));
    const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: magic }, key, plain);
    const file = new Uint8Array(magic.length + iv.length + encrypted.byteLength);
    file.set(magic);
    file.set(iv, magic.length);
    file.set(new Uint8Array(encrypted), magic.length + iv.length);
    return { file, code };
  } finally {
    plain.fill(0);
  }
}

export async function importBook(file, code, now) {
  if (
    !(file instanceof Uint8Array)
    || file.length > maxBookBytes
    || file.length <= magic.length + ivBytes + tagBytes
    || !magic.every((byte, i) => byte === file[i])
  ) {
    throw new ContactBookError("invalid_book", "Invalid contact book");
  }
  const key = await importCodeKey(code, "decrypt");
  const offset = magic.length + ivBytes;
  let decrypted;
  try {
    decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", additionalData: magic, iv: file.subarray(magic.length, offset) },
      key,
      file.subarray(offset),
    );
  } catch {
    throw new ContactBookError("invalid_book", "Could not decrypt contact book");
  }
  const plain = new Uint8Array(decrypted);
  try {
    let records;
    try {
      records = JSON.parse(decoder.decode(plain));
    } catch {
      throw new ContactBookError("invalid_book", "Invalid contact book payload");
    }
    return await checkRecords(records, now);
  } finally {
    plain.fill(0);
  }
}
