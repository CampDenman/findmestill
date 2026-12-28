# FindMeStill Delivery Profile v0.1 (`fms-delivery-v0.1`)

**Status:** Draft (Phase 1 Pilot Specification)
**Scope:** End-to-end encrypted asynchronous message delivery between a browser or native guest client and a FindMeStill desk (or peer) using signed HTTPS store-and-forward mailboxes, RFC 9420 MLS, pairwise random queue identifiers, and blind wake-up notifications.

---

## 1. Transport Architecture Decision Record (ADR)

Following the comparative transport pilot (`docs/transport-pilot.md`, `docs/transport-results.md`) and a 4-way architecture review (2026-12-27), FindMeStill selects **signed HTTPS store-and-forward mailboxes + RFC 9420 MLS + blind push** as the default delivery profile (`fms-delivery-v0.1`):

| Candidate | Decision | Rationale |
|---|---|---|
| **Signed HTTPS Mailboxes + RFC 9420 MLS + Blind Push** | **Selected (Default)** | Works on day 1 inside any modern mobile browser (`fetch` + WebCrypto + WASM) with zero app install, supports deterministic single-authority MLS commit ordering (epoch CAS), gives explicit retention SLAs and honest receipts, self-hosts cleanly on Freeholder, and separates zero-dependency discovery from the messaging runtime. |
| **SimpleX (SMP/XFTP)** | **Rejected as Core Bus** | Requires a native app (or a plaintext-holding web bridge that weakens E2EE), breaking the 15-second browser onboarding loop. Publishing a permanent public `fms1-` card also undercuts SimpleX's no-identifier model. **Adopted pattern:** random per-conversation pairwise queue IDs and revocable capability tokens. |
| **Nostr + Marmot (MLS) / NIP-17** | **Optional Side Channel Only** | Public relays provide no durable retention guarantee or reliable deletion, expose permanent ciphertext and timing metadata, and introduce a second identity ecosystem. NIP-17 may optionally gossip already-public signed discovery moves. |
| **Kubo IPFS** | **Dropped for Private Messages** | Public DHT leaks which peers fetch which CID and does not support dependable deletion. Encrypted attachments belong in ordinary object storage with client-side chunked AEAD and retention expiry jobs. |
| **Oblivious HTTP (RFC 9458)** | **Phase 3 Upgrade** | Layered in front of discovery, KeyPackage fetches, and mailbox drops via an independent, non-colluding relay once the core delivery loop is proven. |

---

## 2. Core Design Rules

1. **Zero-dependency boundary stays in discovery.** The `findmestill` discovery, contact-book, and desk-authority packages remain zero-runtime-dependency. Messaging clients depend on a reviewed RFC 9420 MLS implementation (e.g., OpenMLS WASM on web/Node and native OpenMLS bindings on mobile).
2. **One ordering authority per conversation.** MLS commits require linear epoch ordering. Each conversation has one primary mailbox that enforces compare-and-swap (CAS) on `mlsEpoch` for `commit` envelopes. Backup mailboxes act as store-and-forward failover targets after a signed discovery move, never multi-master active-active writers.
3. **No global identities on the wire.** Outer mailbox envelopes and URL paths MUST NOT contain `fms1-` contact IDs, email addresses, phone numbers, customer display names, business names, or booking IDs.
4. **Capabilities in headers, never URLs.** Queue read and write capabilities MUST be transmitted in `Authorization: Bearer <capability>` headers so they do not leak into standard reverse-proxy access logs or browser history.
5. **No fake accounts for visitors.** A business visitor MUST be able to open an encrypted conversation from a browser without creating a site account, providing an email address, or verifying a phone number.

---

## 3. Pairwise Queue Model

Each conversation allocates two unrelated, cryptographically random opaque queue identifiers (at least 128 bits of entropy, base64url-encoded):

- `deskQueueId`: queue polled by authorized desk staff devices (and written to by the guest).
- `guestQueueId`: private return queue polled by the guest device (and written to by authorized desk devices).

On cold intake, the mailbox issues two independent, high-entropy capability tokens to the guest (hashed with SHA-256 at rest on the server; plaintext tokens are never stored server-side):

- `guestWriteCapability`: authorizes `POST` drops to `deskQueueId` for message 2 onward.
- `guestReadCapability`: authorizes `GET` retrieval and `POST /ack` on `guestQueueId`.

Capabilities are revocable immediately on block, device removal, or policy rotation.

---

## 4. Wire Envelope Format & Padding

All outer application ciphertexts MUST be padded before transport using `padEnvelopePayload` (`findmestill/desk-authority`) to one of four fixed size buckets so outer payload lengths do not leak exact message length:

| Bucket | Exact Byte Size | Framing |
|---|---|---|
| Tier 1 | `1024` bytes (1 KiB) | 4-byte big-endian uint32 plaintext length + payload + zero/random pad |
| Tier 2 | `4096` bytes (4 KiB) | 4-byte big-endian uint32 plaintext length + payload + zero/random pad |
| Tier 3 | `16384` bytes (16 KiB) | 4-byte big-endian uint32 plaintext length + payload + zero/random pad |
| Tier 4 | `65536` bytes (64 KiB) | 4-byte big-endian uint32 plaintext length + payload + zero/random pad |

Payloads larger than `65532` bytes MUST be encrypted client-side in fixed-size authenticated chunks (AES-256-GCM with a fresh random file key) and uploaded to encrypted object storage, with only the encrypted manifest, digest, and key sent inside MLS.

### Outer Envelope JSON

```json
{
  "v": 1,
  "clientMessageId": "0194f000-0000-7000-8000-000000000001",
  "mlsEpoch": 1,
  "kind": "application",
  "paddedCiphertext": "<base64url padded MLSPrivateMessage>",
  "frankTag": "<optional base64url HMAC franking tag>"
}
```

- `kind` MUST be one of `"welcome"`, `"commit"`, `"application"`, or `"ack"`.
- `clientMessageId` is a client-generated unique identifier scoped to `(threadId, queueId)`:
  - Replaying the exact same `clientMessageId` with identical `paddedCiphertext` and `kind` MUST succeed idempotently and return the original receipt (`seq`, `expiresAt`) without creating a duplicate row.
  - Reusing the same `clientMessageId` with different bytes MUST fail closed with HTTP `409 Conflict`.
- On `kind: "commit"`, the mailbox MUST require `expectedEpoch === thread.mlsEpoch` and atomically advance `thread.mlsEpoch` by 1. Stale commits MUST fail with HTTP `409 Conflict`.

---

## 5. HTTP Endpoints (Minimum Profile)

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /api/findmestill/discovery/:identity` | Public | Returns the signed Discovery v0.1 JSON array for the desk. |
| `GET /api/findmestill/desk/:identity/bundle` | Public | Returns the signed Discovery v0.1 chain plus active desk device authorizations (`findmestill-desk-device-v0.1` JWS) and one claimed OpenMLS `KeyPackage` per authorized desk device. |
| `POST /api/findmestill/desk/:identity/intake` | Public (rate-limited) | Opens a new guest thread with an MLS `Welcome` + initial `application` envelope (bounded size, no attachments). Returns `{ threadId, deskQueueId, guestQueueId, guestWriteCapability, guestReadCapability, seq, retentionDays, expiresAt, state: "sent" }`. |
| `POST /api/findmestill/mailbox/envelopes` | `Authorization: Bearer <cap>` or Desk Grant | Submits an envelope to the opposite queue with idempotency and commit epoch CAS. |
| `GET /api/findmestill/mailbox/envelopes?after=<seq>` | `Authorization: Bearer <cap>` or Desk Grant | Retrieves pending envelopes after sequence cursor `after`. |
| `POST /api/findmestill/mailbox/ack` | `Authorization: Bearer <cap>` or Desk Grant | Marks envelope(s) durably processed by an authorized recipient device (`sent` -> `delivered`). |

---

## 6. Honest Delivery States & Retention

Clients MUST NOT display "Delivered" merely because an HTTP `200`/`201` was returned by a mailbox:

| State | Exact Meaning |
|---|---|
| `sending` | Persisted only in the sender's local outgoing queue. |
| `sent` | Durably accepted by the recipient's mailbox under its stated retention window (default: **30 days** for undelivered envelopes). |
| `delivered` | An authorized recipient device decrypted, persisted, and acknowledged the envelope (`ackedAt` recorded). |
| `read` | Optional explicit recipient read receipt inside MLS. |
| `expired` | Retention window elapsed without recipient acknowledgement; ciphertext purged. |
| `failed` | Permanent rejection (conflict, blocked thread, invalid authorization) requiring user action. |

Servers SHOULD purge expired unacknowledged envelopes immediately after `expiresAt`, and purge acknowledged envelopes after a short multi-device catch-up window (default: 72 hours after `ackedAt`) unless the user explicitly enabled encrypted backup storage.

---

## 7. Intake Spam Controls Without Phone Numbers

Public desk intake is necessarily reachable by unauthenticated visitors. Mailboxes MUST defend intake without introducing phone-number gates:

1. **Bounded cold intake:** Enforce strict maximum payload size on `/intake` (default 64 KiB padded envelope) and reject cold attachments until the desk replies or accepts the request.
2. **Per-IP and per-desk rate limits:** Apply sliding-window rate limits to `/bundle` and `/intake`.
3. **Revocable thread capabilities:** Blocking a thread immediately invalidates `guestWriteCapability` and `guestReadCapability`.
4. **Message franking:** Retain an HMAC franking tag per application message so recipients reporting abuse can prove exact reported plaintext to moderation without allowing server-side scanning of normal messages.

---

## 8. Threat Model & Explicit Limitations

Implementations MUST represent privacy guarantees honestly:

- **What IS protected:** Message contents, attachment keys, and sender/recipient display details inside MLS are end-to-end encrypted. A mailbox operator cannot read message plaintext and cannot silently inject an unauthorized staff device without holding the desk's `fms1-` signing key (see `authority-chain-v0.1.md`).
- **What STILL leaks in v0.1:**
  - The mailbox operator observes network IP addresses, request timing, padded bucket sizes, and queue activity (reduced in Phase 3 via independent Oblivious HTTP relays).
  - Push providers (Apple APNs, Google FCM, Mozilla Autopush) observe empty wake-up timing and push endpoint identity. Push payloads MUST remain content-free ("You have a new message").
  - Web-delivered JavaScript depends on the serving origin; native builds and strict CSP/SRI reduce this exposure.
  - Safari on iOS evicts script-writable browser storage after ~7 days without visits unless added to the Home Screen and restricts Web Push to installed Home Screen web apps. Clients MUST warn guest visitors plainly and offer an optional content-free email nudge or passkey/recovery-code export.
