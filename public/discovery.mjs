// SPDX-License-Identifier: Apache-2.0
// FindMeStill Discovery v0.1 — portable, cryptographically signed contact addresses.
// Zero runtime dependencies; works identically in browsers and Node.js 24+ via Web Crypto.

export const profile = "findmestill-card-v0.1";
export const maxRecords = 64;
export const maxCardBytes = 4090;
export const maxDocumentBytes = 262144;
export const maxLifetime = 366 * 86400;
export const maxClockSkew = 300;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const protectedHeaderJson = `{"alg":"Ed25519","typ":"${profile}"}`;
const protectedHeaderSegment = encodeBase64Url(encoder.encode(protectedHeaderJson));
const maxFetchTimeoutMs = 5000;

export class DiscoveryError extends Error {
  constructor(code) {
    super(code);
    this.name = "DiscoveryError";
    this.code = code;
  }
}

function need(condition, code = "invalid_card") {
  if (!condition) throw new DiscoveryError(code);
}

/** Encode arbitrary bytes to canonical unpadded base64url without call-stack spread limits. */
export function encodeBase64Url(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const slice = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/** Decode canonical unpadded base64url, rejecting padding, non-alphabet chars, and non-zero trailing bits. */
export function decodeBase64Url(segment, maxLength) {
  need(
    typeof segment === "string"
      && segment.length > 0
      && segment.length <= maxLength
      && !/[^A-Za-z0-9_-]/.test(segment)
      && segment.length % 4 !== 1,
  );
  const raw = atob(segment.replaceAll("-", "+").replaceAll("_", "/"));
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i);
  need(encodeBase64Url(bytes) === segment);
  return bytes;
}

async function sha256(text) {
  return encodeBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text))));
}

function validateClock(now) {
  need(Number.isSafeInteger(now) && now >= 1, "invalid_clock");
  return now;
}

export function validateContactId(id) {
  need(
    typeof id === "string"
      && id.length === 48
      && /^fms1-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(id),
    "invalid_id",
  );
  return id;
}

export function validateLocator(value) {
  need(
    typeof value === "string"
      && value.length <= 768
      && /^https:\/\/[a-z0-9.-]+(?::[0-9]+)?\/[A-Za-z0-9_~./-]*$/.test(value),
    "invalid_locator",
  );
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new DiscoveryError("invalid_locator");
  }
  need(
    url.href === value
      && url.port !== "0"
      && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(url.hostname)
      && url.hostname.length <= 253
      && !url.hostname.endsWith(".localhost")
      && !url.pathname.includes("//"),
    "invalid_locator",
  );
  return url.href;
}

/** Parse a shareable `https://host/path#fms1-...` contact link into validated `{ id, locator }`. */
export function parseContactLink(value) {
  need(typeof value === "string", "invalid_id");
  const [locator, fragment, extra] = value.trim().split("#");
  const id = validateContactId(extra === undefined ? fragment : undefined);
  return { id, locator: validateLocator(locator) };
}

function parsePayload(bytes) {
  let text;
  let fields;
  try {
    text = decoder.decode(bytes);
    fields = JSON.parse(text);
  } catch {
    throw new DiscoveryError("invalid_card");
  }
  need(
    Array.isArray(fields)
      && fields.length === 9
      && fields[0] === profile
      && JSON.stringify(fields) === text,
  );
  const [, id, key, revision, previous, issuedAt, expiresAt, primary, backups] = fields;
  validateContactId(id);
  need(Number.isSafeInteger(revision) && revision >= 1);
  need(revision === 1 ? previous === null : decodeBase64Url(previous, 43).length === 32);
  need(
    Number.isSafeInteger(issuedAt)
      && issuedAt > 0
      && Number.isSafeInteger(expiresAt)
      && expiresAt > issuedAt
      && expiresAt - issuedAt <= maxLifetime,
  );
  validateLocator(primary);
  need(
    Array.isArray(backups)
      && backups.length <= 2
      && new Set([primary, ...backups]).size === backups.length + 1,
  );
  backups.forEach(validateLocator);
  return { id, key, revision, previous, issuedAt, expiresAt, primary, backups };
}

export async function verifyCard(jws, expectedId, now = Math.floor(Date.now() / 1000)) {
  validateClock(now);
  validateContactId(expectedId);
  need(typeof jws === "string" && jws.length <= maxCardBytes);
  const parts = jws.split(".");
  need(parts.length === 3 && parts[0] === protectedHeaderSegment);
  const [protectedHeader, payload, signature] = parts;
  const card = parsePayload(decodeBase64Url(payload, 3950));
  const rawKey = decodeBase64Url(card.key, 43);
  const sig = decodeBase64Url(signature, 86);
  need(rawKey.length === 32 && sig.length === 64);
  const thumbprint = await sha256(`{"crv":"Ed25519","kty":"OKP","x":"${card.key}"}`);
  need(card.id === expectedId && card.id === `fms1-${thumbprint}`, "identity_mismatch");
  need(card.issuedAt <= now + maxClockSkew, "future_card");
  const key = await crypto.subtle.importKey("raw", rawKey, "Ed25519", false, ["verify"]);
  need(
    await crypto.subtle.verify("Ed25519", key, sig, encoder.encode(`${protectedHeader}.${payload}`)),
    "invalid_signature",
  );
  return { ...card, jws, digest: await sha256(jws) };
}

export async function verifyDocument(records, id, now = Math.floor(Date.now() / 1000)) {
  validateClock(now);
  validateContactId(id);
  need(Array.isArray(records) && records.length >= 1 && records.length <= maxRecords, "invalid_chain");
  const chain = [];
  for (const record of records) {
    const card = await verifyCard(record, id, now);
    const prior = chain.at(-1);
    need(card.revision === chain.length + 1, "invalid_chain");
    if (prior) {
      need(card.previous === prior.digest && card.issuedAt >= prior.issuedAt, "invalid_chain");
    }
    chain.push(card);
  }
  return chain;
}

// A pin is the exact compact JWS previously selected and persisted by the client.
async function selectWithEvidence(id, documents, pinned, now) {
  validateClock(now);
  validateContactId(id);
  need(Array.isArray(documents), "invalid_chain");
  const results = await Promise.allSettled(documents.map(records => verifyDocument(records, id, now)));
  const seen = new Map(pinned ? [[pinned.revision, pinned.digest]] : []);
  if (pinned?.previous) seen.set(pinned.revision - 1, pinned.previous);
  let head = pinned;
  let highestPublished = 0;
  for (const result of results) {
    if (result.status === "rejected") continue;
    for (const card of result.value) {
      need(!seen.has(card.revision) || seen.get(card.revision) === card.digest, "conflicting_cards");
      seen.set(card.revision, card.digest);
    }
    const candidate = result.value.at(-1);
    highestPublished = Math.max(highestPublished, candidate.revision);
    if (!head || candidate.revision > head.revision) head = candidate;
  }
  need(head, "no_verified_card");
  need(head.expiresAt > now, "expired_card");
  return { card: head, confirmed: highestPublished === head.revision };
}

export async function selectCard(id, documents, { pin, now = Math.floor(Date.now() / 1000) } = {}) {
  validateClock(now);
  const pinned = pin === undefined ? undefined : await verifyCard(pin, id, now);
  return (await selectWithEvidence(id, documents, pinned, now)).card;
}

export async function readCardDocument(locator, fetcher = fetch) {
  validateLocator(locator);
  const response = await fetcher(locator, {
    headers: { Accept: "application/json" },
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    cache: "no-store",
    signal: AbortSignal.timeout(maxFetchTimeoutMs),
  });
  const contentType = response.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  if (response.status !== 200 || !response.body || contentType !== "application/json") {
    await response.body?.cancel().catch(() => {});
    throw new DiscoveryError("unavailable_document");
  }
  const declaredLength = response.headers.get("content-length");
  if (declaredLength !== null) {
    const parsedLength = Number(declaredLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxDocumentBytes) {
      await response.body.cancel().catch(() => {});
      throw new DiscoveryError("document_too_large");
    }
  }

  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    let next;
    while (!(next = await reader.read()).done) {
      total += next.value.length;
      need(total <= maxDocumentBytes, "document_too_large");
      chunks.push(next.value);
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  try {
    return JSON.parse(decoder.decode(bytes));
  } catch {
    throw new DiscoveryError("invalid_card");
  }
}

export async function checkContact({ id, locator, pin, fetcher = fetch, now }) {
  validateContactId(id);
  const clock = () => validateClock(now ?? Math.floor(Date.now() / 1000));
  const initialNow = clock();
  const saved = pin === undefined ? undefined : await verifyCard(pin, id, initialNow);
  const locators = saved ? [saved.primary, ...saved.backups] : [validateLocator(locator)];
  // A caller may supply a fresh, explicit introduction for a saved contact.
  if (saved && locator !== undefined) locators.push(validateLocator(locator));
  const responses = await Promise.allSettled([...new Set(locators)].map(url => readCardDocument(url, fetcher)));
  const documents = responses.filter(result => result.status === "fulfilled").map(result => result.value);
  const finishNow = clock();
  const result = await selectWithEvidence(id, documents, saved, finishNow);
  need(result.card.expiresAt > clock(), "expired_card");
  return result;
}

export async function resolveContact(options) {
  return (await checkContact(options)).card;
}
