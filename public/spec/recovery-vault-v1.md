# FindMeStill Encrypted Recovery Vault v1 (`findmestill.recovery-vault.v1`)

**Status:** Draft (Phase 2 Specification)
**Scope:** Protects saved contacts, mailbox capabilities, and user-selected message history against browser storage eviction (including iOS Safari's ~7-day script-storage eviction) and lost devices without giving any server the ability to decrypt user data.

---

## 1. Threat Model & Explicit Trade-Offs

- **Zero server custody:** A hosting server stores only opaque ciphertext bytes. Support staff can never reset a password to read or recover private history.
- **Honest recovery choice:** Backing up historical messages weakens strict per-message forward secrecy if the recovery secret is later compromised. Clients MUST present an explicit user choice:
  - `policy: "none"` (contacts + active thread capabilities only; zero message history in backup)
  - `policy: "30d"` (last 30 days of non-excluded chats)
  - `policy: "all"` (all non-excluded chats)
- **Two unlock mechanisms (same vault format):**
  1. **Unsynced Recovery Code (`fmsvault1-...`):** 256 bits of fresh random entropy displayed once for printing or password-manager storage. Recommended for high-risk users and browsers without WebAuthn PRF.
  2. **Passkey WebAuthn PRF Wrap (`prf`):** Uses the 32-byte deterministic output of WebAuthn's `prf` extension (`HKDF-SHA256` with domain separation `"findmestill.recovery-vault.v1.prf"`) to derive the AES-256-GCM wrap key. Synced passkeys inherit the security of the user's Apple iCloud Keychain or Google Password Manager account; clients MUST disclose that clearly.

---

## 2. Binary Wire Format

```text
Offset 0..29   : ASCII magic header "findmestill.recovery-vault.v1\n" (30 bytes, also used as AES-GCM AAD)
Offset 30..41  : 12-byte random AES-256-GCM IV
Offset 42..end : AES-256-GCM ciphertext + 16-byte authentication tag
```

- Maximum vault size: `16 MiB` (`16,777,216` bytes).
- Decrypted plaintext is strict UTF-8 JSON (no BOM):
  ```json
  {
    "v": 1,
    "createdAt": 1766800000,
    "historyPolicy": "30d",
    "pins": [["fms1-...", "<compactJws>"]],
    "threads": [
      {
        "threadId": "uuid",
        "identity": "fms1-...",
        "guestWriteCapability": "opaque",
        "guestReadCapability": "opaque",
        "mlsState": "base64",
        "mlsEpoch": 1,
        "excludeHistory": false
      }
    ],
    "history": [
      {
        "threadId": "uuid",
        "seq": 2,
        "sender": "guest",
        "body": "plaintext",
        "createdAt": "2026-12-28T00:00:00.000Z"
      }
    ]
  }
  ```
- Every `[id, jws]` pair inside `pins` MUST verify under Discovery v0.1 (`verifyCard`) or Discovery v1.1 before import succeeds.
- When `historyPolicy === "none"`, `history` MUST be empty (`[]`). Any thread marked `excludeHistory: true` MUST NOT appear in `history`.
