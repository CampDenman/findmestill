// SPDX-License-Identifier: Apache-2.0
// FindMeStill Discovery v1.1: root-signed governance chain (`findmestill-id-v1`) +
// unbounded operational-key locator records (`findmestill-loc-v1`).
// Zero runtime dependencies; works identically in browsers and Node.js 24+ via Web Crypto.

import {
  DiscoveryError,
  decodeBase64Url,
  encodeBase64Url,
  maxCardBytes,
  maxClockSkew,
  maxLifetime,
  maxRecords,
  validateContactId,
  validateLocator,
} from "./discovery.mjs";
import { deriveContactId } from "./desk-authority.mjs";

export const governanceProfile = "findmestill-id-v1";
export const locatorProfile = "findmestill-loc-v1";
export const maxDelegationLifetime = 400 * 86400;
export const minRecoveryDelaySeconds = 86400;
export const allowedDelegationScopes = Object.freeze(["desk.device", "move", "renew", "transport"]);
export const allowedEndpointKeys = Object.freeze(["bundle", "calls", "mailbox"]);

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const idHeaderSegment = encodeBase64Url(encoder.encode(`{"alg":"Ed25519","typ":"${governanceProfile}"}`));
const locHeaderSegment = encodeBase64Url(encoder.encode(`{"alg":"Ed25519","typ":"${locatorProfile}"}`));

function need(condition, code = "invalid_card") {
  if (!condition) throw new DiscoveryError(code);
}

function validateClock(now) {
  need(Number.isSafeInteger(now) && now >= 1, "invalid_clock");
  return now;
}

async function sha256B64Url(text) {
  return encodeBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text))));
}

function canonicalRootJwk(jwk) {
  need(
    jwk
      && typeof jwk === "object"
      && !Array.isArray(jwk)
      && Object.keys(jwk).length === 3
      && jwk.crv === "Ed25519"
      && jwk.kty === "OKP"
      && typeof jwk.x === "string"
      && decodeBase64Url(jwk.x, 43).length === 32,
  );
  return { crv: "Ed25519", kty: "OKP", x: jwk.x };
}

function validateDigest(value) {
  need(typeof value === "string" && value.length === 43 && decodeBase64Url(value, 43).length === 32);
  return value;
}

function validateDelegationScopes(scopes) {
  need(Array.isArray(scopes) && scopes.length >= 1 && scopes.length <= allowedDelegationScopes.length, "invalid_scope");
  const seen = new Set();
  for (const s of scopes) {
    need(typeof s === "string" && allowedDelegationScopes.includes(s) && !seen.has(s), "invalid_scope");
    seen.add(s);
  }
  const sorted = [...scopes].sort();
  need(scopes.every((s, i) => s === sorted[i]), "invalid_scope");
  return sorted;
}

function canonicalizeDetails(kind, details) {
  need(details && typeof details === "object" && !Array.isArray(details));
  if (kind === "genesis") {
    need(Object.keys(details).length === 0);
    return {};
  }
  if (kind === "delegate") {
    const keys = Object.keys(details).sort();
    need(keys.length === 4 && keys.join(",") === "expiresAt,notBefore,opKey,scopes");
    const { expiresAt, notBefore, opKey, scopes } = details;
    need(Number.isSafeInteger(notBefore) && notBefore >= 1);
    need(Number.isSafeInteger(expiresAt) && expiresAt > notBefore && expiresAt - notBefore <= maxDelegationLifetime, "invalid_lifetime");
    validateDigest(opKey);
    const validScopes = validateDelegationScopes(scopes);
    return { expiresAt, notBefore, opKey, scopes: validScopes };
  }
  if (kind === "revoke") {
    const keys = Object.keys(details);
    need(keys.length === 1 && keys[0] === "delegationDigest");
    return { delegationDigest: validateDigest(details.delegationDigest) };
  }
  if (kind === "pq-commit") {
    const keys = Object.keys(details).sort();
    need(keys.length === 2 && keys.join(",") === "alg,publicKeySha256");
    need(details.alg === "ML-DSA-65");
    return { alg: "ML-DSA-65", publicKeySha256: validateDigest(details.publicKeySha256) };
  }
  if (kind === "recovery-policy") {
    const keys = Object.keys(details).sort();
    need(keys.length === 3 && keys.join(",") === "delaySeconds,guardians,threshold");
    const { delaySeconds, guardians, threshold } = details;
    need(Number.isSafeInteger(delaySeconds) && delaySeconds >= minRecoveryDelaySeconds);
    need(Array.isArray(guardians) && guardians.length >= 1 && guardians.length <= 7);
    const seen = new Set();
    for (const g of guardians) {
      validateContactId(g);
      need(!seen.has(g));
      seen.add(g);
    }
    need(Number.isSafeInteger(threshold) && threshold >= 1 && threshold <= guardians.length);
    return { delaySeconds, guardians: [...guardians], threshold };
  }
  throw new DiscoveryError("invalid_card");
}

function canonicalizeEndpoints(endpoints) {
  need(endpoints && typeof endpoints === "object" && !Array.isArray(endpoints));
  const keys = Object.keys(endpoints);
  const sorted = [...keys].sort();
  need(keys.every((k, i) => k === sorted[i]));
  const out = {};
  for (const key of sorted) {
    need(allowedEndpointKeys.includes(key));
    out[key] = validateLocator(endpoints[key]);
  }
  return out;
}

/** Sign one root-authorized governance event (`findmestill-id-v1`). */
export async function signGovernanceEvent({
  rootPrivateKey,
  rootPublicJwk,
  revision,
  previousJws = null,
  issuedAt,
  kind,
  details = {},
}) {
  const jwk = canonicalRootJwk(rootPublicJwk);
  const identity = await deriveContactId(jwk);
  need(Number.isSafeInteger(revision) && revision >= 1 && revision <= maxRecords);
  validateClock(issuedAt);
  if (revision === 1) {
    need(previousJws === null && kind === "genesis");
  } else {
    need(typeof previousJws === "string" && previousJws.length > 0);
  }
  const previousDigest = previousJws === null ? null : await sha256B64Url(previousJws);
  const canonicalDetails = canonicalizeDetails(kind, details);
  const payload = [
    governanceProfile,
    identity,
    jwk,
    revision,
    previousDigest,
    issuedAt,
    kind,
    canonicalDetails,
  ];
  const payloadSegment = encodeBase64Url(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${idHeaderSegment}.${payloadSegment}`;
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", rootPrivateKey, encoder.encode(signingInput)));
  need(sig.length === 64, "invalid_signature");
  const jws = `${signingInput}.${encodeBase64Url(sig)}`;
  need(jws.length <= maxCardBytes);
  return jws;
}

/** Verify a single `findmestill-id-v1` governance event. */
export async function verifyGovernanceEvent(compactJws, expectedIdentity, now = Math.floor(Date.now() / 1000)) {
  validateContactId(expectedIdentity);
  validateClock(now);
  need(typeof compactJws === "string" && compactJws.length > 0 && compactJws.length <= maxCardBytes);
  const parts = compactJws.split(".");
  need(parts.length === 3 && parts[0] === idHeaderSegment);
  const signature = decodeBase64Url(parts[2], 86);
  need(signature.length === 64);
  const raw = decodeBase64Url(parts[1], maxCardBytes);
  let text;
  let fields;
  try {
    text = decoder.decode(raw);
    fields = JSON.parse(text);
  } catch {
    throw new DiscoveryError("invalid_card");
  }
  need(Array.isArray(fields) && fields.length === 8);
  const [profile, identity, rawJwk, revision, previousDigest, issuedAt, kind, details] = fields;
  need(profile === governanceProfile);
  validateContactId(identity);
  need(identity === expectedIdentity, "identity_mismatch");
  const rootPublicKey = canonicalRootJwk(rawJwk);
  need(Number.isSafeInteger(revision) && revision >= 1 && revision <= maxRecords);
  if (revision === 1) {
    need(previousDigest === null && kind === "genesis");
  } else {
    validateDigest(previousDigest);
  }
  need(Number.isSafeInteger(issuedAt) && issuedAt >= 1 && issuedAt <= now + maxClockSkew, "future_card");
  const canonicalDetails = canonicalizeDetails(kind, details);
  const canonical = JSON.stringify([
    governanceProfile,
    identity,
    rootPublicKey,
    revision,
    previousDigest,
    issuedAt,
    kind,
    canonicalDetails,
  ]);
  need(canonical === text);
  need((await deriveContactId(rootPublicKey)) === identity, "identity_mismatch");

  const verifyKey = await crypto.subtle.importKey("jwk", rootPublicKey, "Ed25519", false, ["verify"]);
  const ok = await crypto.subtle.verify(
    "Ed25519",
    verifyKey,
    signature,
    encoder.encode(`${parts[0]}.${parts[1]}`),
  );
  need(ok, "invalid_signature");

  return {
    profile,
    identity,
    rootPublicKey,
    revision,
    previousDigest,
    issuedAt,
    kind,
    details: canonicalDetails,
    compactJws,
    digest: await sha256B64Url(compactJws),
  };
}

/** Verify a complete `findmestill-id-v1` governance chain and derive active delegations, PQ commit, and recovery policy. */
export async function verifyGovernanceChain(records, expectedIdentity, now = Math.floor(Date.now() / 1000)) {
  validateContactId(expectedIdentity);
  validateClock(now);
  need(Array.isArray(records) && records.length >= 1 && records.length <= maxRecords);
  const events = [];
  const delegations = new Map();
  const revoked = new Set();
  let pqCommit = null;
  let recoveryPolicy = null;

  for (const compactJws of records) {
    const prev = events.at(-1);
    const event = await verifyGovernanceEvent(compactJws, expectedIdentity, now);
    need(event.revision === events.length + 1);
    need(event.previousDigest === (prev ? prev.digest : null));
    if (prev) need(event.issuedAt >= prev.issuedAt);
    events.push(event);

    if (event.kind === "delegate") {
      delegations.set(event.digest, {
        digest: event.digest,
        opKey: event.details.opKey,
        scopes: event.details.scopes,
        notBefore: event.details.notBefore,
        expiresAt: event.details.expiresAt,
      });
    } else if (event.kind === "revoke") {
      revoked.add(event.details.delegationDigest);
    } else if (event.kind === "pq-commit") {
      pqCommit = event.details;
    } else if (event.kind === "recovery-policy") {
      recoveryPolicy = event.details;
    }
  }

  const activeDelegations = new Map();
  for (const [digest, del] of delegations) {
    if (!revoked.has(digest)) {
      activeDelegations.set(digest, del);
    }
  }

  return {
    identity: expectedIdentity,
    rootPublicKey: events[0].rootPublicKey,
    events,
    head: events.at(-1),
    activeDelegations,
    revokedDelegations: revoked,
    pqCommit,
    recoveryPolicy,
  };
}

/** Sign an unbounded `findmestill-loc-v1` locator record with either an active operational key or the offline root key. */
export async function signLocatorRecord({
  signingPrivateKey,
  identity,
  delegationDigest = null,
  sequence,
  issuedAt,
  expiresAt,
  primary,
  backups = [],
  endpoints = {},
  previousPrimary = null,
}) {
  validateContactId(identity);
  if (delegationDigest !== null) validateDigest(delegationDigest);
  need(Number.isSafeInteger(sequence) && sequence >= 1);
  validateClock(issuedAt);
  validateClock(expiresAt);
  need(expiresAt > issuedAt && expiresAt - issuedAt <= maxLifetime, "invalid_lifetime");
  const validPrimary = validateLocator(primary);
  need(Array.isArray(backups) && backups.length <= 2);
  const validBackups = backups.map(validateLocator);
  need(new Set([validPrimary, ...validBackups]).size === 1 + validBackups.length, "invalid_locator");
  const validEndpoints = canonicalizeEndpoints(endpoints);
  const validPrev = previousPrimary === null ? null : validateLocator(previousPrimary);

  const payload = [
    locatorProfile,
    identity,
    delegationDigest,
    sequence,
    issuedAt,
    expiresAt,
    validPrimary,
    validBackups,
    validEndpoints,
    validPrev,
  ];
  const payloadSegment = encodeBase64Url(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${locHeaderSegment}.${payloadSegment}`;
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", signingPrivateKey, encoder.encode(signingInput)));
  need(sig.length === 64, "invalid_signature");
  const jws = `${signingInput}.${encodeBase64Url(sig)}`;
  need(jws.length <= maxCardBytes);
  return jws;
}

/** Verify a `findmestill-loc-v1` locator record against an already-verified governance state. */
export async function verifyLocatorRecord(compactJws, governanceState, now = Math.floor(Date.now() / 1000), options = {}) {
  validateClock(now);
  need(typeof compactJws === "string" && compactJws.length > 0 && compactJws.length <= maxCardBytes);
  const parts = compactJws.split(".");
  need(parts.length === 3 && parts[0] === locHeaderSegment);
  const signature = decodeBase64Url(parts[2], 86);
  need(signature.length === 64);
  const raw = decodeBase64Url(parts[1], maxCardBytes);
  let text;
  let fields;
  try {
    text = decoder.decode(raw);
    fields = JSON.parse(text);
  } catch {
    throw new DiscoveryError("invalid_card");
  }
  need(Array.isArray(fields) && fields.length === 10);
  const [profile, identity, delegationDigest, sequence, issuedAt, expiresAt, primary, backups, endpoints, previousPrimary] = fields;
  need(profile === locatorProfile);
  need(identity === governanceState.identity, "identity_mismatch");
  need(Number.isSafeInteger(sequence) && sequence >= 1);
  need(Number.isSafeInteger(issuedAt) && issuedAt >= 1 && issuedAt <= now + maxClockSkew, "future_card");
  need(Number.isSafeInteger(expiresAt) && expiresAt > issuedAt && expiresAt - issuedAt <= maxLifetime, "invalid_lifetime");
  if (!options.allowExpired) {
    need(expiresAt > now, "expired_card");
  }
  const validPrimary = validateLocator(primary);
  need(Array.isArray(backups) && backups.length <= 2);
  const validBackups = backups.map(validateLocator);
  need(new Set([validPrimary, ...validBackups]).size === 1 + validBackups.length, "invalid_locator");
  const validEndpoints = canonicalizeEndpoints(endpoints);
  const validPrev = previousPrimary === null ? null : validateLocator(previousPrimary);

  const canonical = JSON.stringify([
    locatorProfile,
    identity,
    delegationDigest,
    sequence,
    issuedAt,
    expiresAt,
    validPrimary,
    validBackups,
    validEndpoints,
    validPrev,
  ]);
  need(canonical === text);

  let verifyJwk;
  let signerScopes;
  if (delegationDigest === null) {
    verifyJwk = governanceState.rootPublicKey;
    signerScopes = [...allowedDelegationScopes];
  } else {
    validateDigest(delegationDigest);
    need(!governanceState.revokedDelegations.has(delegationDigest), "revoked_delegation");
    const del = governanceState.activeDelegations.get(delegationDigest);
    need(del !== undefined, "unknown_delegation");
    need(issuedAt >= del.notBefore && issuedAt < del.expiresAt, "expired_delegation");
    if (!options.allowExpired) {
      need(del.expiresAt > now, "expired_delegation");
    }
    need(del.scopes.includes("renew"), "missing_scope");
    if (Object.keys(validEndpoints).length > 0) {
      need(del.scopes.includes("transport"), "missing_scope");
    }
    verifyJwk = { crv: "Ed25519", kty: "OKP", x: del.opKey };
    signerScopes = del.scopes;
  }

  const key = await crypto.subtle.importKey("jwk", verifyJwk, "Ed25519", false, ["verify"]);
  const ok = await crypto.subtle.verify(
    "Ed25519",
    key,
    signature,
    encoder.encode(`${parts[0]}.${parts[1]}`),
  );
  need(ok, "invalid_signature");

  return {
    profile,
    identity,
    delegationDigest,
    signedByRoot: delegationDigest === null,
    signerScopes,
    sequence,
    issuedAt,
    expiresAt,
    primary: validPrimary,
    backups: validBackups,
    endpoints: validEndpoints,
    previousPrimary: validPrev,
    compactJws,
    digest: await sha256B64Url(compactJws),
  };
}

/**
 * Select the winning Discovery v1.1 state from one or more candidate `{ idChain, locator }`
 * bundles, enforcing governance chain fork detection, locator sequence collision detection,
 * and strict `"move"` scope enforcement whenever `primary` changes relative to a saved pin.
 */
export async function selectDiscoveryV11(
  identity,
  bundles,
  { pin = null, now = Math.floor(Date.now() / 1000) } = {},
) {
  validateContactId(identity);
  validateClock(now);
  need(Array.isArray(bundles));

  const observedGov = new Map();
  let winningGov = null;
  let pinnedGovEvent = null;

  if (pin?.idHeadJws) {
    pinnedGovEvent = await verifyGovernanceEvent(pin.idHeadJws, identity, now);
    observedGov.set(pinnedGovEvent.revision, pinnedGovEvent.compactJws);
  }

  const validBundles = [];
  for (const bundle of bundles) {
    if (!bundle || !Array.isArray(bundle.idChain) || typeof bundle.locator !== "string") continue;
    let gov;
    try {
      gov = await verifyGovernanceChain(bundle.idChain, identity, now);
    } catch {
      continue;
    }
    if (pinnedGovEvent) {
      const pred = gov.events[pinnedGovEvent.revision - 2];
      if (pred && pred.digest !== pinnedGovEvent.previousDigest) {
        throw new DiscoveryError("conflict");
      }
    }
    for (const ev of gov.events) {
      const seen = observedGov.get(ev.revision);
      if (seen !== undefined && seen !== ev.compactJws) {
        throw new DiscoveryError("conflict");
      }
      observedGov.set(ev.revision, ev.compactJws);
    }
    if (!winningGov || gov.head.revision > winningGov.head.revision) {
      winningGov = gov;
    }
    validBundles.push({ gov, locatorJws: bundle.locator });
  }

  need(winningGov !== null, "no_valid_card");

  const observedLoc = new Map();
  let pinnedLoc = null;
  if (pin?.locJws) {
    pinnedLoc = await verifyLocatorRecord(pin.locJws, winningGov, now, { allowExpired: true });
    observedLoc.set(pinnedLoc.sequence, pinnedLoc.compactJws);
  }

  let bestLoc = pinnedLoc;
  for (const { locatorJws } of validBundles) {
    let loc;
    try {
      loc = await verifyLocatorRecord(locatorJws, winningGov, now);
    } catch (err) {
      if (err instanceof DiscoveryError && err.code === "revoked_delegation") {
        throw err;
      }
      continue;
    }
    const seen = observedLoc.get(loc.sequence);
    if (seen !== undefined && seen !== loc.compactJws) {
      throw new DiscoveryError("conflict");
    }
    observedLoc.set(loc.sequence, loc.compactJws);

    if (pinnedLoc && loc.sequence >= pinnedLoc.sequence && loc.primary !== pinnedLoc.primary) {
      if (!loc.signedByRoot && !loc.signerScopes.includes("move")) {
        throw new DiscoveryError("unauthorized_move");
      }
    }
    if (!bestLoc || loc.sequence > bestLoc.sequence) {
      bestLoc = loc;
    }
  }

  need(bestLoc !== null && bestLoc.expiresAt > now, "expired_card");
  return {
    identity,
    governance: winningGov,
    locator: bestLoc,
    pin: {
      identity,
      idHeadJws: winningGov.head.compactJws,
      locSequence: bestLoc.sequence,
      locDigest: bestLoc.digest,
      locJws: bestLoc.compactJws,
    },
  };
}
