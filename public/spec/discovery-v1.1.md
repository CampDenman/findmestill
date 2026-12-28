# FindMeStill Discovery v1.1 (`findmestill-id-v1` + `findmestill-loc-v1`)

**Status:** Draft (Phase 2 Specification; backward-compatible alongside frozen Discovery v0.1)
**Scope:** Eliminates the 64-revision lifetime ceiling and monthly offline root ceremonies by splitting rare root-signed governance events from operational-key-signed locator renewals, while preserving strict fail-closed fork detection and zero runtime dependencies.

---

## 1. Why Split Into Two Record Types

Discovery v0.1 (`findmestill-card-v0.1`) remains frozen and supported forever for existing verifiers. However, v0.1 couples routine freshness renewals to the full hash-linked root history (capped at 64 records).

Discovery v1.1 separates **durable governance** from **renewable routing**:

```text
Offline Ed25519 Identity Root (fms1-<SHA256-JWK-thumbprint>)
        |
        | signs rare hash-linked governance chain (findmestill-id-v1)
        | events: genesis | delegate | revoke | pq-commit | recovery-policy
        v
Active Delegated Operational Key (Ed25519, bounded expiry <= 400 days, narrow scopes)
        |
        | signs unbounded single locator record (findmestill-loc-v1)
        | 53-bit monotonic sequence + short TTL + primary/backups + service endpoints
        v
Verifier Pin: { identity, idHeadDigest, locSequence, locDigest }
```

- A hosted server receives an operational key scoped only to `["renew", "transport"]` (or `["renew", "transport", "desk.device"]`). It auto-renews locator freshness without touching the offline root, and **cannot** unilaterally redirect the primary domain to a new origin unless explicitly granted `"move"` scope or signed by the offline root.
- The governance chain (`findmestill-id-v1`) stays tiny (a few events per decade), while locator sequences (`findmestill-loc-v1`) advance up to `Number.MAX_SAFE_INTEGER` (53 bits) with zero history bloat.

---

## 2. Governance Chain (`findmestill-id-v1`)

Each governance record is a compact JWS (`header.payload.signature`):

- **Protected header (exact UTF-8 bytes):**
  ```json
  {"alg":"Ed25519","typ":"findmestill-id-v1"}
  ```
- **Canonical JSON array payload (8 positional fields):**
  ```json
  [
    "findmestill-id-v1",
    "<identity: fms1-...>",
    {"crv":"Ed25519","kty":"OKP","x":"<root pubkey base64url>"},
    1,
    null,
    1766800000,
    "genesis",
    {}
  ]
  ```

### Governance Event Kinds (index `6`) & Details Object (index `7`)

| Kind | Exact Details Shape | Semantics |
|---|---|---|
| `"genesis"` | `{}` | Mandatory at `revision === 1` with `previousDigest === null`. Anchors `identity`. |
| `"delegate"` | `{"expiresAt":<int>,"notBefore":<int>,"opKey":"<43-char base64url raw Ed25519>","scopes":["renew","transport"]}` | Authorizes one Ed25519 operational public key. `expiresAt - notBefore <= 400 * 86400`. Allowed scopes (sorted, unique): `"desk.device"`, `"move"`, `"renew"`, `"transport"`. |
| `"revoke"` | `{"delegationDigest":"<43-char sha256 base64url of target delegate JWS>"}` | Immediately invalidates that delegation (and any locator signed under it). |
| `"pq-commit"` | `{"alg":"ML-DSA-65","publicKeySha256":"<43-char sha256 base64url>"}` | Commits the root to a future post-quantum signing key without exceeding v1 card size limits. |
| `"recovery-policy"` | `{"delaySeconds":604800,"guardians":["fms1-..."],"threshold":2}` | Registers t-of-n guardian IDs with a mandatory contestable delay (`delaySeconds >= 86400`, `1 <= threshold <= guardians.length <= 7`) so an active root can veto unauthorized rotation. |

- Maximum governance chain length per document: `64` records (rare events only).
- Maximum compact JWS size per governance record: `4090` bytes.
- Every record in the chain MUST be signed by `rootPublicKey`, have `revision === index + 1`, link `previousDigest === sha256(previousCompactJws)`, and maintain non-decreasing `issuedAt`.

---

## 3. Unbounded Locator Record (`findmestill-loc-v1`)

A locator record is a single compact JWS (no history chain attached):

- **Protected header (exact UTF-8 bytes):**
  ```json
  {"alg":"Ed25519","typ":"findmestill-loc-v1"}
  ```
- **Canonical JSON array payload (10 positional fields):**
  ```json
  [
    "findmestill-loc-v1",
    "<identity: fms1-...>",
    "<delegationDigest: 43-char sha256 base64url of active delegate JWS, or null if signed by root>",
    42,
    1766800000,
    1769392000,
    "https://studio.example/api/findmestill/discovery-v1.1/fms1-...",
    ["https://backup.example/cards/studio.json"],
    {"bundle":"https://studio.example/api/findmestill/desk/fms1-.../bundle","mailbox":"https://studio.example/api/findmestill/mailbox"},
    null
  ]
  ```

### Locator Field Rules

| Index | Field | Validation Rule |
|---|---|---|
| `0` | `profile` | Literal `"findmestill-loc-v1"`. |
| `1` | `identity` | Valid `fms1-` Contact ID matching the governance chain. |
| `2` | `delegationDigest` | Either `null` (signed directly by the offline root key) OR the exact SHA-256 base64url digest of a `"delegate"` event in `idChain` that is NOT revoked and satisfies `notBefore <= issuedAt < expiresAt` and `expiresAt > now`. |
| `3` | `sequence` | Safe positive integer (`1 <= sequence <= Number.MAX_SAFE_INTEGER`). |
| `4` | `issuedAt` | Unix timestamp seconds (`<= now + 300`). |
| `5` | `expiresAt` | Unix timestamp seconds (`issuedAt < expiresAt`, `expiresAt - issuedAt <= 366 * 86400`, `expiresAt > now`). |
| `6` | `primary` | Valid HTTPS locator (`validateLocator`). Changing `primary` relative to a saved pin requires either `delegationDigest === null` (root signature) OR `"move"` in the delegation's `scopes`. |
| `7` | `backups` | Array of 0 to 2 distinct valid HTTPS locators distinct from `primary`. |
| `8` | `endpoints` | Canonical object with optional HTTPS URL keys drawn from `["bundle", "calls", "mailbox"]` (keys sorted lexically). Setting or changing endpoints requires root signature or `"transport"` scope. |
| `9` | `previousPrimary` | Optional previous primary HTTPS URL (`string | null`) for transparent move auditing. |

---

## 4. Pin Selection & Conflict Detection (`selectDiscoveryV11`)

A client saves a pin `{ identity, idHeadJws, locJws }`:

1. Verify every candidate bundle's `idChain` against `identity` and against `pin.idHeadJws` (same fork detection rules as v0.1: two different governance records at the same revision MUST fail closed with `conflict`).
2. Verify every candidate `locator` against the winning governance chain's active delegations and current clock `now`.
3. If two valid locators (or a candidate and `pin.locJws`) share the exact same `sequence` with different compact JWS bytes, fail closed with `conflict` and preserve the saved pin.
4. Select the valid locator with the highest `sequence >= pin.sequence`.
5. If the winning locator changes `primary` compared to `pin.primary` and was signed by an operational key lacking `"move"` scope, reject with `unauthorized_move`!
6. Backward compatibility: desks SHOULD also publish one annual Discovery v0.1 card (`366`-day TTL) so legacy v0.1 verifiers continue resolving cleanly for up to 64 years.
