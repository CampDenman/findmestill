// SPDX-License-Identifier: Apache-2.0
// FindMeStill Phase 3 Oblivious HTTP Privacy Relay Profile (`findmestill-ohttp-v1`,
// RFC 9458 IP-blinding architecture using pure Web Crypto ECDH P-256 + HKDF-SHA256 + AES-256-GCM).
// Zero runtime dependencies; works identically in browsers and Node.js 24+.

import { decodeBase64Url, encodeBase64Url } from "./discovery.mjs";

export const ohttpProfile = "findmestill-ohttp-v1";
export const OHTTP_REQUEST_MEDIA_TYPE = "message/ohttp-req";
export const OHTTP_RESPONSE_MEDIA_TYPE = "message/ohttp-res";
export const OHTTP_ALG_P256_HKDF_SHA256_AES256GCM = 1;
export const maxOhttpBytes = 256 * 1024;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const reqSalt = encoder.encode("findmestill-ohttp-v1:req-salt");
const reqInfo = encoder.encode("findmestill-ohttp-v1:req-key");
const resInfo = encoder.encode("findmestill-ohttp-v1:res-key");
const reqAadPrefix = encoder.encode("findmestill-ohttp-v1:req:");
const resAadPrefix = encoder.encode("findmestill-ohttp-v1:res:");
const rawPubKeyBytes = 65; // Uncompressed P-256 point (0x04 || X || Y)
const headerBytes = 2 + rawPubKeyBytes; // keyId (1) + algId (1) + clientPub (65)
const nonceBytes = 12;
const tagBytes = 16;

export class OhttpError extends Error {
  constructor(code, message = code) {
    super(message);
    this.name = "OhttpError";
    this.code = code;
  }
}

function need(condition, code = "invalid_ohttp") {
  if (!condition) throw new OhttpError(code);
}

function concatBytes(...parts) {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function sanitizeHeaders(headers) {
  if (!headers) return [];
  const entries = Array.isArray(headers) ? headers : Object.entries(headers);
  const out = [];
  for (const pair of entries) {
    need(Array.isArray(pair) && pair.length === 2, "invalid_headers");
    const [k, v] = pair;
    need(typeof k === "string" && typeof v === "string" && k.length >= 1 && k.length <= 128 && v.length <= 4096, "invalid_headers");
    need(!/[\r\n]/.test(k) && !/[\r\n]/.test(v), "invalid_headers");
    out.push([k.toLowerCase(), v]);
  }
  return out;
}

async function deriveAesKey(sharedSecret, salt, info, usage) {
  const ikm = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    [usage],
  );
}

/** Generate a P-256 ECDH gateway keypair and its public OHTTP key configuration. */
export async function generateOhttpGatewayKeyPair(keyId = 1) {
  need(Number.isInteger(keyId) && keyId >= 0 && keyId <= 255, "invalid_key_id");
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const publicKeyConfig = await exportOhttpKeyConfig(pair.publicKey, keyId);
  return {
    keyId,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicKeyConfig,
  };
}

/** Export a gateway public key into the canonical JSON key configuration object. */
export async function exportOhttpKeyConfig(publicKey, keyId = 1) {
  need(Number.isInteger(keyId) && keyId >= 0 && keyId <= 255, "invalid_key_id");
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", publicKey));
  need(raw.length === rawPubKeyBytes && raw[0] === 0x04, "invalid_key_config");
  return {
    profile: ohttpProfile,
    keyId,
    algId: OHTTP_ALG_P256_HKDF_SHA256_AES256GCM,
    publicKey: encodeBase64Url(raw),
  };
}

/** Validate an OHTTP gateway public key configuration object. */
export function validateOhttpKeyConfig(config) {
  need(config && typeof config === "object" && !Array.isArray(config), "invalid_key_config");
  need(config.profile === ohttpProfile, "invalid_key_config");
  need(Number.isInteger(config.keyId) && config.keyId >= 0 && config.keyId <= 255, "invalid_key_config");
  need(config.algId === OHTTP_ALG_P256_HKDF_SHA256_AES256GCM, "unsupported_algorithm");
  const raw = decodeBase64Url(config.publicKey, 128);
  need(raw.length === rawPubKeyBytes && raw[0] === 0x04, "invalid_key_config");
  return { keyId: config.keyId, algId: config.algId, rawPublicKey: raw };
}

/**
 * Encapsulate an HTTP request for IP-blinding transport through an untrusted OHTTP relay.
 * Returns the opaque `encapsulatedRequest` bytes (`message/ohttp-req`) and `clientContext`
 * needed to decrypt the gateway's matching response.
 */
export async function encapsulateOhttpRequest(keyConfig, request) {
  const cfg = validateOhttpKeyConfig(keyConfig);
  need(request && typeof request === "object", "invalid_request");
  const method = String(request.method || "GET").toUpperCase();
  need(["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method), "invalid_method");
  need(typeof request.path === "string" && request.path.startsWith("/") && !request.path.startsWith("//"), "invalid_path");
  const headers = sanitizeHeaders(request.headers);
  const bodyBytes = request.body instanceof Uint8Array
    ? request.body
    : typeof request.body === "string"
      ? encoder.encode(request.body)
      : new Uint8Array(0);

  const plain = encoder.encode(
    JSON.stringify([method, request.path, headers, bodyBytes.length > 0 ? encodeBase64Url(bodyBytes) : ""]),
  );
  need(headerBytes + nonceBytes + plain.length + tagBytes <= maxOhttpBytes, "request_too_large");

  const gatewayPub = await crypto.subtle.importKey(
    "raw",
    cfg.rawPublicKey,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const ephemeral = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const ephemeralPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const sharedSecret = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: gatewayPub }, ephemeral.privateKey, 256),
  );

  const header = new Uint8Array(headerBytes);
  header[0] = cfg.keyId;
  header[1] = cfg.algId;
  header.set(ephemeralPubRaw, 2);

  const reqNonce = crypto.getRandomValues(new Uint8Array(nonceBytes));
  const reqKey = await deriveAesKey(sharedSecret, concatBytes(reqSalt, header), reqInfo, "encrypt");
  const aad = concatBytes(reqAadPrefix, header);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: reqNonce, additionalData: aad }, reqKey, plain),
  );
  plain.fill(0);

  return {
    encapsulatedRequest: concatBytes(header, reqNonce, ciphertext),
    clientContext: { sharedSecret, header, reqNonce },
  };
}

/**
 * Decapsulate an incoming `message/ohttp-req` packet at the origin gateway.
 * Returns the inner HTTP request and `serverContext` needed to encrypt the response.
 */
export async function decapsulateOhttpRequest(gatewayPrivateKey, expectedKeyId, encapsulatedRequest) {
  need(
    encapsulatedRequest instanceof Uint8Array
      && encapsulatedRequest.length > headerBytes + nonceBytes + tagBytes
      && encapsulatedRequest.length <= maxOhttpBytes,
    "invalid_ohttp",
  );
  const header = encapsulatedRequest.subarray(0, headerBytes);
  need(header[0] === expectedKeyId, "unknown_key_id");
  need(header[1] === OHTTP_ALG_P256_HKDF_SHA256_AES256GCM, "unsupported_algorithm");
  const clientPubRaw = header.subarray(2, headerBytes);
  need(clientPubRaw[0] === 0x04, "invalid_ohttp");
  const reqNonce = encapsulatedRequest.subarray(headerBytes, headerBytes + nonceBytes);
  const ciphertext = encapsulatedRequest.subarray(headerBytes + nonceBytes);

  let clientPub;
  let sharedSecret;
  let decrypted;
  try {
    clientPub = await crypto.subtle.importKey(
      "raw",
      clientPubRaw,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      [],
    );
    sharedSecret = new Uint8Array(
      await crypto.subtle.deriveBits({ name: "ECDH", public: clientPub }, gatewayPrivateKey, 256),
    );
    const reqKey = await deriveAesKey(sharedSecret, concatBytes(reqSalt, header), reqInfo, "decrypt");
    const aad = concatBytes(reqAadPrefix, header);
    decrypted = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv: reqNonce, additionalData: aad }, reqKey, ciphertext),
    );
  } catch {
    throw new OhttpError("decryption_failed");
  }

  let parsed;
  try {
    parsed = JSON.parse(decoder.decode(decrypted));
  } catch {
    throw new OhttpError("invalid_request");
  } finally {
    decrypted.fill(0);
  }
  need(Array.isArray(parsed) && parsed.length === 4, "invalid_request");
  const [method, path, rawHeaders, bodyB64] = parsed;
  need(["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method), "invalid_method");
  need(typeof path === "string" && path.startsWith("/") && !path.startsWith("//"), "invalid_path");
  const headers = sanitizeHeaders(rawHeaders);
  const body = typeof bodyB64 === "string" && bodyB64.length > 0
    ? decodeBase64Url(bodyB64, maxOhttpBytes * 2)
    : new Uint8Array(0);

  return {
    request: { method, path, headers, body },
    serverContext: {
      sharedSecret,
      header: new Uint8Array(header),
      reqNonce: new Uint8Array(reqNonce),
    },
  };
}

/** Encapsulate an HTTP response at the gateway (`message/ohttp-res`) so the relay never reads it. */
export async function encapsulateOhttpResponse(serverContext, response) {
  need(serverContext && serverContext.sharedSecret instanceof Uint8Array, "invalid_context");
  need(Number.isInteger(response.status) && response.status >= 100 && response.status <= 599, "invalid_status");
  const headers = sanitizeHeaders(response.headers);
  const bodyBytes = response.body instanceof Uint8Array
    ? response.body
    : typeof response.body === "string"
      ? encoder.encode(response.body)
      : new Uint8Array(0);

  const plain = encoder.encode(
    JSON.stringify([response.status, headers, bodyBytes.length > 0 ? encodeBase64Url(bodyBytes) : ""]),
  );
  need(nonceBytes + plain.length + tagBytes <= maxOhttpBytes, "response_too_large");

  const resNonce = crypto.getRandomValues(new Uint8Array(nonceBytes));
  const resKey = await deriveAesKey(
    serverContext.sharedSecret,
    concatBytes(serverContext.reqNonce, resNonce, serverContext.header),
    resInfo,
    "encrypt",
  );
  const aad = concatBytes(resAadPrefix, resNonce);
  try {
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv: resNonce, additionalData: aad }, resKey, plain),
    );
    return concatBytes(resNonce, ciphertext);
  } finally {
    plain.fill(0);
    serverContext.sharedSecret.fill(0);
  }
}

/** Decapsulate a `message/ohttp-res` packet back at the browser client. */
export async function decapsulateOhttpResponse(clientContext, encapsulatedResponse) {
  need(clientContext && clientContext.sharedSecret instanceof Uint8Array, "invalid_context");
  need(
    encapsulatedResponse instanceof Uint8Array
      && encapsulatedResponse.length > nonceBytes + tagBytes
      && encapsulatedResponse.length <= maxOhttpBytes,
    "invalid_ohttp",
  );
  const resNonce = encapsulatedResponse.subarray(0, nonceBytes);
  const ciphertext = encapsulatedResponse.subarray(nonceBytes);

  let decrypted;
  try {
    const resKey = await deriveAesKey(
      clientContext.sharedSecret,
      concatBytes(clientContext.reqNonce, resNonce, clientContext.header),
      resInfo,
      "decrypt",
    );
    const aad = concatBytes(resAadPrefix, resNonce);
    decrypted = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv: resNonce, additionalData: aad }, resKey, ciphertext),
    );
  } catch {
    throw new OhttpError("decryption_failed");
  } finally {
    clientContext.sharedSecret.fill(0);
  }

  let parsed;
  try {
    parsed = JSON.parse(decoder.decode(decrypted));
  } catch {
    throw new OhttpError("invalid_response");
  } finally {
    decrypted.fill(0);
  }
  need(Array.isArray(parsed) && parsed.length === 3, "invalid_response");
  const [status, rawHeaders, bodyB64] = parsed;
  need(Number.isInteger(status) && status >= 100 && status <= 599, "invalid_status");
  const headers = sanitizeHeaders(rawHeaders);
  const body = typeof bodyB64 === "string" && bodyB64.length > 0
    ? decodeBase64Url(bodyB64, maxOhttpBytes * 2)
    : new Uint8Array(0);

  return { status, headers, body };
}
