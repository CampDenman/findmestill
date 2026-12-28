// SPDX-License-Identifier: Apache-2.0
// Zero-CLI browser identity generator for FindMeStill (Discovery v0.1 + v1.1).
// Generates Ed25519 keys strictly inside this browser tab via Web Crypto; private
// keys are never transmitted to any server.

import { deriveContactId } from "./desk-authority.mjs";
import { encodeBase64Url, maxLifetime, validateLocator } from "./discovery.mjs";
import { signGovernanceEvent, signLocatorRecord } from "./discovery-v1.1.mjs";

const encoder = new TextEncoder();

function toPem(pkcs8Bytes) {
  const b64 = btoa(String.fromCharCode(...new Uint8Array(pkcs8Bytes)));
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

function downloadText(filename, text, type = "application/json") {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function wireKeygenUi() {
  const form = document.getElementById("keygen-form");
  if (!form) return;
  const primaryInput = document.getElementById("keygen-primary");
  const backupInput = document.getElementById("keygen-backup");
  const status = document.getElementById("keygen-status");
  const output = document.getElementById("keygen-output");
  const idField = document.getElementById("keygen-id");
  const chainField = document.getElementById("keygen-chain");
  const dlRootBtn = document.getElementById("keygen-download-root");
  const dlChainBtn = document.getElementById("keygen-download-chain");
  const dlV11Btn = document.getElementById("keygen-download-v11");

  let lastGenerated = null;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    status.textContent = "Generating Ed25519 identity locally in this browser...";
    try {
      const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
      const rawJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
      const publicJwk = { crv: "Ed25519", kty: "OKP", x: rawJwk.x };
      const identity = await deriveContactId(publicJwk);
      const pkcs8 = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
      const rootPem = toPem(pkcs8);

      const rawPrimary = primaryInput.value.trim().replace("{id}", identity);
      const primary = validateLocator(rawPrimary);
      const rawBackup = backupInput.value.trim().replace("{id}", identity);
      const backups = rawBackup ? [validateLocator(rawBackup)] : [];

      const now = Math.floor(Date.now() / 1000);
      const expiresAt = now + maxLifetime;

      // Sign Discovery v0.1 genesis card (366-day TTL)
      const headerV01 = encodeBase64Url(encoder.encode('{"alg":"Ed25519","typ":"findmestill-card-v0.1"}'));
      const payloadV01 = encodeBase64Url(encoder.encode(JSON.stringify([
        "findmestill-card-v0.1",
        identity,
        publicJwk.x,
        1,
        null,
        now,
        expiresAt,
        primary,
        backups,
      ])));
      const inputV01 = `${headerV01}.${payloadV01}`;
      const sigV01 = new Uint8Array(await crypto.subtle.sign("Ed25519", pair.privateKey, encoder.encode(inputV01)));
      const v01Chain = [`${inputV01}.${encodeBase64Url(sigV01)}`];

      // Sign Discovery v1.1 governance genesis + root locator bundle
      const gov1 = await signGovernanceEvent({
        rootPrivateKey: pair.privateKey,
        rootPublicJwk: publicJwk,
        revision: 1,
        issuedAt: now,
        kind: "genesis",
      });
      const loc1 = await signLocatorRecord({
        signingPrivateKey: pair.privateKey,
        identity,
        delegationDigest: null,
        sequence: 1,
        issuedAt: now,
        expiresAt,
        primary,
        backups,
      });
      const v11Bundle = { idChain: [gov1], locator: loc1 };

      lastGenerated = {
        identity,
        rootPem,
        v01Json: JSON.stringify(v01Chain, null, 2) + "\n",
        v11Json: JSON.stringify(v11Bundle, null, 2) + "\n",
      };

      idField.value = identity;
      chainField.value = lastGenerated.v01Json;
      output.hidden = false;
      status.textContent = "Identity created locally. Download and store your offline root PEM safely before closing this tab.";
    } catch (error) {
      status.textContent = error instanceof Error ? `Could not create identity: ${error.message}` : "Could not create identity.";
    }
  });

  dlRootBtn?.addEventListener("click", () => {
    if (!lastGenerated) return;
    downloadText(`${lastGenerated.identity}.root.pem`, lastGenerated.rootPem, "application/x-pem-file");
  });
  dlChainBtn?.addEventListener("click", () => {
    if (!lastGenerated) return;
    downloadText(`${lastGenerated.identity}.card.json`, lastGenerated.v01Json, "application/json");
  });
  dlV11Btn?.addEventListener("click", () => {
    if (!lastGenerated) return;
    downloadText(`${lastGenerated.identity}.discovery-v1.1.json`, lastGenerated.v11Json, "application/json");
  });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wireKeygenUi, { once: true });
  } else {
    wireKeygenUi();
  }
}
