#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// FindMeStill CLI — offline key generation, card signing, verification, inspection, and resolution.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { open, readFile, writeFile } from "node:fs/promises";
import {
  checkContact,
  maxDocumentBytes,
  maxLifetime,
  maxRecords,
  parseContactLink,
  profile,
  resolveContact,
  selectCard,
  validateContactId,
  validateLocator,
  verifyDocument,
} from "./public/discovery.mjs";
import { publishPage } from "./public/publish-page.mjs";

const VERSION = "1.0.0";
const USAGE = [
  `findmestill ${VERSION} (${profile})`,
  "",
  "Usage:",
  "  findmestill keygen ROOT.pem",
  "  findmestill issue ROOT.pem PRIMARY TTL_SECONDS PRIOR.json|- [BACKUP ...]",
  "  findmestill verify CONTACT_ID DOCUMENT.json [UTC_SECONDS]",
  "  findmestill inspect DOCUMENT.json [CONTACT_ID] [UTC_SECONDS]",
  "  findmestill publish-page PAGE_URL CONTACT_ID DOCUMENT.json [PUBLIC_NAME]",
  "  findmestill resolve 'https://host/path#fms1-ID'",
  "  findmestill refresh SAVED_CARD.json [NEW_LOCATOR]",
  "  findmestill --help | --version",
].join("\n");

async function readDocument(path) {
  const file = await open(path, "r");
  try {
    const bytes = Buffer.alloc(maxDocumentBytes + 1);
    let size = 0;
    while (size <= maxDocumentBytes) {
      const { bytesRead } = await file.read(bytes, size, bytes.length - size);
      if (!bytesRead) break;
      size += bytesRead;
    }
    if (size > maxDocumentBytes) throw new Error("Document exceeds the discovery byte limit");
    return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, size)));
  } finally {
    await file.close();
  }
}

const hash = input => createHash("sha256").update(input).digest("base64url");
const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
const output = value => process.stdout.write(JSON.stringify(value, null, 2) + "\n");
const [command, ...args] = process.argv.slice(2);

function parseClock(when) {
  if (when === undefined) return undefined;
  const now = Number(when);
  if (!Number.isSafeInteger(now) || now <= 0) throw new Error("Invalid UTC timestamp");
  return now;
}

async function issue([rootPath, primary, duration, priorPath, ...backups]) {
  const lifetime = Number(duration);
  if (!Number.isSafeInteger(lifetime) || lifetime < 1 || lifetime > maxLifetime) {
    throw new Error(`Expected a lifetime in seconds between 1 and ${maxLifetime}`);
  }
  validateLocator(primary);
  backups.forEach(validateLocator);
  if (backups.length > 2 || new Set([primary, ...backups]).size !== backups.length + 1) {
    throw new Error("Supply up to two backup locators distinct from primary and from each other");
  }
  const pemBytes = await readFile(rootPath);
  let privateKey;
  try {
    privateKey = createPrivateKey(pemBytes);
  } finally {
    pemBytes.fill(0);
  }
  if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("Expected an Ed25519 root key");
  const { x } = createPublicKey(privateKey).export({ format: "jwk" });
  const id = `fms1-${hash(JSON.stringify({ crv: "Ed25519", kty: "OKP", x }))}`;
  const now = Math.floor(Date.now() / 1000);
  const prior = priorPath === "-" ? [] : await readDocument(priorPath);
  if (!Array.isArray(prior) || prior.length >= maxRecords || (priorPath !== "-" && prior.length === 0)) {
    throw new Error("Invalid prior document");
  }
  if (prior.length > 0) {
    try {
      await verifyDocument(prior, id, now);
    } catch (error) {
      throw new Error(`Prior document does not match this Ed25519 root key or chain rules (${error.code ?? error.message})`);
    }
  }
  const previous = prior.length ? hash(prior.at(-1)) : null;
  const header = encode({ alg: "Ed25519", typ: profile });
  const payload = encode([profile, id, x, prior.length + 1, previous, now, now + lifetime, primary, backups]);
  const signed = `${header}.${payload}`;
  const jws = `${signed}.${sign(null, Buffer.from(signed), privateKey).toString("base64url")}`;
  const document = [...prior, jws];
  await selectCard(id, [document], { now });
  console.error(`${primary}#${id}`);
  output(document);
}

async function inspect([documentPath, maybeId, maybeWhen]) {
  const document = await readDocument(documentPath);
  if (!Array.isArray(document) || document.length === 0 || typeof document[0] !== "string") {
    throw new Error("Expected a signed FindMeStill discovery chain JSON array");
  }
  let id = maybeId;
  let now = parseClock(maybeWhen);
  if (id !== undefined && /^[0-9]+$/.test(id) && maybeWhen === undefined) {
    now = parseClock(id);
    id = undefined;
  }
  if (id === undefined) {
    const parts = document[0].split(".");
    if (parts.length !== 3) throw new Error("Invalid JWS record");
    const parsed = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    id = validateContactId(parsed?.[1]);
  }
  const effectiveNow = now ?? Math.floor(Date.now() / 1000);
  const chain = await verifyDocument(document, id, effectiveNow);
  const head = chain.at(-1);
  output({
    profile,
    id: head.id,
    revisions: chain.length,
    head: {
      revision: head.revision,
      primary: head.primary,
      backups: head.backups,
      issuedAt: head.issuedAt,
      expiresAt: head.expiresAt,
      expired: head.expiresAt <= effectiveNow,
      digest: head.digest,
      shareLink: `${head.primary}#${head.id}`,
    },
  });
}

try {
  if (command === "--help" || command === "-h" || command === "help") {
    process.stdout.write(USAGE + "\n");
  } else if (command === "--version" || command === "-V") {
    process.stdout.write(`${VERSION}\n`);
  } else if (command === "keygen" && args.length === 1) {
    const { privateKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    await writeFile(args[0], privateKey, { mode: 0o600, flag: "wx" });
  } else if (command === "issue" && args.length >= 4 && args.length <= 6) {
    await issue(args);
  } else if (command === "verify" && (args.length === 2 || args.length === 3)) {
    const [id, document, when] = args;
    output(await selectCard(id, [await readDocument(document)], { now: parseClock(when) }));
  } else if (command === "inspect" && args.length >= 1 && args.length <= 3) {
    await inspect(args);
  } else if (command === "publish-page" && (args.length === 3 || args.length === 4)) {
    const [pageUrl, id, file, label] = args;
    const { html } = await publishPage(pageUrl, id, await readDocument(file), label);
    process.stdout.write(html);
  } else if (command === "resolve" && args.length === 1) {
    const { id, locator } = parseContactLink(args[0]);
    output(await resolveContact({ id, locator }));
  } else if (command === "refresh" && (args.length === 1 || args.length === 2)) {
    const saved = await readDocument(args[0]);
    if (!saved || typeof saved !== "object" || Array.isArray(saved) || typeof saved.id !== "string" || typeof saved.jws !== "string") {
      throw new Error("Expected a saved card object containing { id, jws } (as returned by resolve/refresh)");
    }
    const locator = args[1] === undefined ? undefined : validateLocator(args[1]);
    const { card, confirmed } = await checkContact({ id: saved.id, pin: saved.jws, locator });
    if (!confirmed) console.error("Using the saved card. No host confirmed its revision.");
    output(card);
  } else {
    throw new Error(USAGE);
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
