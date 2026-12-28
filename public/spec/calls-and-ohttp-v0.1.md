# FindMeStill Private Calls, Oblivious HTTP & Post-Quantum Profile v0.1

**Status:** Draft (Phase 3 Foundations Specification)
**Scope:** Documents the Phase 3 privacy extensions layered cleanly on top of `fms-delivery-v0.1` without replacing the HTTPS mailbox or breaking browser compatibility: always-relayed LiveKit E2EE calls, Oblivious HTTP (RFC 9458) IP blinding, and post-quantum confidentiality readiness.

---

## 1. Always-Relayed E2EE Voice & Video Calls (`fms-call-v0.1`)

Direct peer-to-peer WebRTC leaks a creator's or customer's home IP address to the remote party via ICE host/srflx candidates. For business and creator desks, **relayed media via an SFU (LiveKit) with end-to-end frame encryption is the mandatory default**:

1. **MLS-Only Signaling & Keying:**
   - Call invitations and per-call 256-bit media keys travel strictly inside the conversation's existing RFC 9420 MLS group (`kind: "application"` control payload), derived or randomly generated per call generation and rotated immediately whenever a participant leaves or is revoked.
   - The LiveKit SFU NEVER sees the media encryption key and forwards only E2EE frames (`ExternalE2EEKeyProvider`, AES-GCM frame encryption).
   - Clients MUST refuse silent downgrade to unencrypted media.
2. **Metadata-Minimized LiveKit Tokens:**
   - `roomName`: cryptographically random opaque per-call token (128+ bits, base64url); never the `threadId`, `fms1-` contact ID, or business name.
   - `participantIdentity`: cryptographically random opaque per-call seat token (128+ bits); never `userId:deviceId` or guest UUID.
   - `participantName`: empty string `""`; display names stay inside MLS, never on the SFU.
   - Recording and server-side transcription MUST be disabled by default.
3. **Honest Disclosure:** The SFU and TURN operator still observe caller/callee network IPs, room timing, participant count, and packet sizes/bandwidth.

---

## 2. Oblivious HTTP (RFC 9458) IP-Blinding Layer

To prevent a mailbox operator from correlating client IP addresses with queue IDs or discovery lookups:

```text
Client ---(Binary HTTP encrypted to Gateway HPKE key)---> Independent OHTTP Relay
                                                            (sees client IP, NOT request path/body)
                                                                      |
                                                                      v
                                                            Mailbox OHTTP Gateway
                                                            (sees request path/body, NOT client IP)
                                                                      |
                                                                      v
                                                            FindMeStill Mailbox / Discovery API
```

- **Strict non-collusion requirement:** The OHTTP Relay MUST be operated by a genuinely separate legal entity from the Mailbox Gateway. Self-hosting both on the same operator provides zero IP-correlation defense.
- **Target operations (in priority order):**
  1. `GET /api/findmestill/discovery/:identity` and `/discovery-v1.1/:identity`
  2. `GET /api/findmestill/desk/:identity/bundle`
  3. `POST /api/findmestill/desk/:identity/intake`
  4. `POST` / `GET /api/findmestill/mailbox/envelopes` (with `Authorization: Bearer <capability>` encapsulated inside the encrypted OHTTP inner request!)
- Direct HTTPS remains supported as fallback when no independent OHTTP relay is configured.

---

## 3. Post-Quantum Confidentiality & Identity Migration Plan

Harvest-now-decrypt-later attacks threaten **message confidentiality today**, whereas signature forgery on Discovery cards requires an active online fault-tolerant quantum computer at the moment of verification:

1. **Confidentiality first (Phase 3a):**
   - Wrap outer mailbox envelopes (`fms-delivery-v0.1`) with an optional hybrid `X25519 + ML-KEM-768` (X-Wing) outer KEM layer to device-held keys, or negotiate a standardized hybrid PQ RFC 9420 MLS ciphersuite once available in pinned OpenMLS WASM.
   - Clients MUST NOT advertise "post-quantum protected" until the hybrid layer is active on both endpoints.
2. **Signature agility (Phase 3b):**
   - Discovery v1.1 already reserves the `pq-commit` governance event (`{"alg":"ML-DSA-65","publicKeySha256":"..."}`) so an offline root can commit to its ML-DSA-65 public key today inside the 4,090-byte card bound.
   - Because ML-DSA-65 public keys (1,952 bytes) and signatures (3,309 bytes) exceed Discovery v0.1's 4,090-byte limit, a future `findmestill-card-v2` / `fms2-` profile will raise the per-card bound to `16,384` bytes and verify hybrid Ed25519 + ML-DSA-65 once native ML-DSA lands in WebCrypto across Chromium, WebKit, and Gecko.
