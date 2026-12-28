# FindMeStill Desk Device Authority Chain v0.1 (`findmestill-desk-device-v0.1`)

**Status:** Draft (Phase 1 Pilot Specification)
**Scope:** Cryptographically binds a verified FindMeStill contact identity (`fms1-...`) to each authorized messaging device's Ed25519 MLS leaf signature key, preventing a compromised server or relay from silently adding unauthorized eavesdropping devices to a customer conversation.

---

## 1. Problem Statement

FindMeStill Discovery v0.1 proves that a website controls the current signed location of a permanent `fms1-` contact ID. RFC 9420 MLS provides forward-secret, post-compromise-secure group encryption across leaf devices.

Without a signed link between the two, a compromised web host could serve a legitimate Discovery v0.1 card while handing visitors an unauthorized MLS `KeyPackage` controlled by an attacker.

`findmestill-desk-device-v0.1` closes that gap:

```text
FindMeStill Identity Root (fms1-<SHA256-JWK-thumbprint>, Ed25519)
        |
        | signs compact JWS (typ: "findmestill-desk-device-v0.1")
        v
Authorized Desk Device (deviceId, userId, Ed25519 devicePublicKey, scopes, expiry)
        |
        | signs RFC 9420 MLS KeyPackage leaf credential
        v
Verified Customer <-> Desk MLS Group
```

---

## 2. Wire Format

A desk device authorization is a single compact JWS (`header.payload.signature`) using the exact same strict Ed25519 canonical JSON conventions as Discovery v0.1:

- **Protected header (exact UTF-8 bytes):**
  ```json
  {"alg":"Ed25519","typ":"findmestill-desk-device-v0.1"}
  ```
- **Canonical JSON array payload (9 positional fields, compact JSON, no insignificant whitespace):**
  ```json
  [
    "findmestill-desk-device-v0.1",
    "<identity: fms1-...>",
    {"crv":"Ed25519","kty":"OKP","x":"<root pubkey base64url>"},
    "<deviceId: lowercase UUID>",
    "<memberId: lowercase UUID>",
    "<devicePublicKey: raw 32-byte Ed25519 pubkey base64url>",
    ["desk.message"],
    1766800000,
    1798336000
  ]
  ```

### Field Rules

| Index | Name | Validation Rule |
|---|---|---|
| `0` | `profile` | Literal `"findmestill-desk-device-v0.1"`. |
| `1` | `identity` | Valid `fms1-` contact ID matching the JWK thumbprint of field `2`. |
| `2` | `rootPublicKey` | Canonical Ed25519 JWK (`{"crv":"Ed25519","kty":"OKP","x":"..."}`) whose RFC 7638 thumbprint equals `identity`. |
| `3` | `deviceId` | Lowercase UUID (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`). |
| `4` | `memberId` | Lowercase UUID representing the authorized local staff seat in the desk directory (never a global personal `fms1-`). |
| `5` | `devicePublicKey` | Unpadded base64url encoding of the exact 32-byte raw Ed25519 public key used in the device's MLS `KeyPackage`. |
| `6` | `scopes` | Non-empty sorted array of unique scope strings drawn from `["desk.message", "desk.call"]`. |
| `7` | `issuedAt` | Safe integer Unix timestamp (seconds). MUST NOT exceed `now + 300`. |
| `8` | `expiresAt` | Safe integer Unix timestamp (seconds). MUST satisfy `issuedAt < expiresAt`, `expiresAt - issuedAt <= 366 * 86400`, and `expiresAt > now` when accepting new threads. |

- Maximum compact JWS length: `2048` UTF-8 bytes.
- Signature MUST verify under `rootPublicKey` (Ed25519 over `ASCII(headerSegment + "." + payloadSegment)`).

---

## 3. Client Verification Rules (Fail-Closed)

Before a guest browser encrypts message #1 (or adds a new desk device to an existing conversation):

1. Verify the desk's Discovery v0.1 chain against the expected `fms1-` identity (and against any saved pin).
2. For each candidate desk device returned by `/api/findmestill/desk/:identity/bundle`, verify its `authorizationJws` against the exact pinned `fms1-` identity and current clock `now`.
3. Confirm that:
   - `authorization.identity === pinnedContact.id`
   - `authorization.rootPublicKey.x === pinnedContact.publicKey.x`
   - `authorization.deviceId === bundleDevice.deviceId`
   - `authorization.memberId === bundleDevice.userId`
   - `authorization.devicePublicKey === bundleDevice.signatureKey` (matching the raw 32-byte Ed25519 key embedded inside the MLS `KeyPackage`!)
   - `authorization.scopes.includes("desk.message")`
   - `authorization.expiresAt > now`
4. Reject the entire device entry on ANY mismatch. If zero authorized desk devices verify, abort and display an error rather than falling back to unverified encryption.

---

## 4. MLS Credential Naming

- **Desk leaf credential:** `<memberId>:<deviceId>` (compatible with Freeholder's OpenMLS WASM leaf parser) accompanied by the verified `findmestill-desk-device-v0.1` authorization binding `(identity, memberId, deviceId, devicePublicKey)`.
- **Guest leaf credential:** `<ephemeralGuestId>:<guestDeviceId>` where both UUIDs are randomly generated per relationship inside the guest browser. The guest never needs to publish a global `fms1-` identity or reveal an email/phone number to start a private conversation.

---

## 5. Staff Revocation

When a staff member leaves or loses a device:

1. The desk administrator revokes the desk device and/or desk grant.
2. The server immediately stops returning that device in `/bundle` and marks its unused `KeyPackage`s claimed.
3. Any active desk device or guest device removes the revoked `deviceId` via an MLS `commit` (epoch CAS on the primary mailbox), establishing post-compromise security for all subsequent messages.
4. Revocation protects future messages only; it cannot erase plaintext a previously authorized device already decrypted and exported.
