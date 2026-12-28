# FindMeStill

**An open, zero-dependency protocol for portable, cryptographically signed contact addresses.**

Save a contact once and keep them even if they lose their domain, switch hosting
providers, or replace their device. A FindMeStill contact ID (`fms1-...`) is
derived directly from an offline Ed25519 root key (RFC 7638 JWK thumbprint). The
owner publishes signed revisions (including domain moves) to their primary
host and up to two independent backups. Verifiers enforce monotonic chains,
detect signed forks against saved pins, and never require a central directory.

- **Protocol site & whitepaper:** [findmestill.org](https://findmestill.org)
- **Live reference verifier:** [findmestill.com](https://findmestill.com)
- **Specifications:**
  - [Discovery v0.1](public/spec/discovery-v0.1.md)
  - [Discovery v1.1 (Delegated Operational Keys & Unbounded Sequences)](public/spec/discovery-v1.1.md)
  - [Delivery Profile v0.1 (HTTPS Mailboxes + MLS)](public/spec/delivery-v0.1.md)
  - [Desk Device Authority Chain v0.1](public/spec/authority-chain-v0.1.md)
  - [Encrypted Recovery Vault v1 (Passkey PRF + Recovery Code)](public/spec/recovery-vault-v1.md)
  - [Private Calls, OHTTP & Post-Quantum Profile v0.1](public/spec/calls-and-ohttp-v0.1.md)
  - [Encrypted Contact Book v1](public/spec/contact-book-v1.md)
  - [Searchable Contact Page](public/spec/searchable-page.md)
- **Conformance vectors:** [discovery-v0.1.json](public/fixtures/discovery-v0.1.json) · [discovery-predecessor-v0.1.json](public/fixtures/discovery-predecessor-v0.1.json) · [contact-book-v1.json](public/fixtures/contact-book-v1.json) · [interop.json](public/interop.json)
- **Native integration:** Ships built into [Freeholder](https://github.com/CampDenman/freeholder) (`v1.1.1+`) for business desk pinning, signed discovery publication, per-staff grants, and CRM/booking linkage.
- **License:** [Apache-2.0](LICENSE) · **Zero npm runtime or build dependencies.**

---

## Quickstart

### Run the reference PWA & server locally

Requires **Node.js 24+**, **Python 3**, and **OpenSSL 3** (for local TLS
conformance tests):

```sh
npm ci --offline --ignore-scripts
npm test
npm run build
npm start
```

Open <http://127.0.0.1:8080> and select **Try a sample move**, or check
<http://127.0.0.1:8080/healthz>.

### Issue, inspect, publish, and resolve a contact card (CLI)

Generate and keep your Ed25519 root key **offline** (never upload `root.pem` to
a web host). Publish only the signed JSON chain returned by `issue`.

```sh
node client.mjs keygen root.pem

# Issue genesis card (revision 1) with a 366-day TTL and an independent backup
node client.mjs issue root.pem https://studio.example/cards/desk.json 31622400 - \
  https://backup.example/cards/desk.json > initial.json

# Inspect a signed chain
node client.mjs inspect initial.json

# Sign a domain move (revision 2) and publish moved.json at both the backup and new primary
node client.mjs issue root.pem https://moved.example/cards/desk.json 31622400 initial.json \
  https://backup.example/cards/desk.json > moved.json

# Generate a crawlable public HTML discovery page (/fms)
node client.mjs publish-page https://moved.example/fms "$CONTACT_ID" moved.json "Studio Name" > fms.html

# Resolve from a share link and refresh against saved pins + backups
node client.mjs resolve 'https://studio.example/cards/desk.json#fms1-CONTACT_ID' > saved.json
node client.mjs refresh saved.json > refreshed.json
```

### Use as a zero-dependency JS/TS library

```js
import { checkContact, parseContactLink, selectCard } from "findmestill";
import { selectDiscoveryV11, signGovernanceEvent, signLocatorRecord } from "findmestill/discovery-v1.1";
import { exportBook, importBook } from "findmestill/contact-book";
import { exportRecoveryVault, importRecoveryVault } from "findmestill/recovery-vault";
import { signDeskDeviceAuthorization, verifyDeskDeviceAuthorization } from "findmestill/desk-authority";
import { publishPage } from "findmestill/publish-page";
```

Full TypeScript declarations are bundled in [`types/index.d.ts`](types/index.d.ts).

---

## Offline recovery & browser verifier

- **Offline PWA shell:** Every static asset is pinned with a SHA-256 Subresource
  Integrity digest in `dist/sw.js`. Evicted assets are re-fetched with
  `credentials: "omit"`, `redirect: "error"`, and strict SRI verification.
- **Encrypted Contact Book (`*.fmsbook`):** Export all saved pins encrypted with
  a fresh 256-bit AES-GCM key and AAD-bound header (`findmestill.contact-book.v1\n`).
  Store the displayed `fmsbook1-...` recovery code separately from the file.
  Restore works completely offline on any trusted origin; existing local pins
  take precedence.
- **Search-guided recovery:** Publish an optional `/fms` HTML page containing
  your stable ID and signed card link so peers who lose every saved host can
  still discover and cryptographically verify a new location.
- **End-to-end two-person browser drill:** Build `dist` and run
  `node checks/discovery-recovery-browser.mjs` (with local Playwright + Chrome;
  set `FMS_PLAYWRIGHT_MODULE` if Playwright lives outside this checkout).

## Architecture & release verification

- A clean `npm run build` embeds the exact Git commit SHA in `dist/release.json`
  and packages a reproducible source archive at `dist/source.tar.gz`. Set
  `FINDMESTILL_REVISION=<sha>` in CI/release builds to fail closed on any dirty
  tree or revision mismatch.
- `server.mjs` listens on `127.0.0.1:${PORT:-8080}` by default (for deployment
  behind a TLS reverse proxy), serves only an explicit static allowlist plus
  `/fms`, `/fms/card.json`, `/cards/*.json`, `/contact/*.json`, and `/healthz`,
  enforces `realpath` symlink containment, and sets strict security headers
  (`CSP`, `X-Frame-Options: DENY`, `COOP`, `CORP`, `Permissions-Policy`) with
  bounded HTTP DoS timeouts.

## Security & status

This release covers the stable **Discovery v0.1** profile (signed contact cards,
backup-assisted moves, encrypted offline contact books, and searchable discovery
pages). Private message delivery, storage receipts, reply retrieval, calls, and
scheduling evolve in separate profiles informed by the SimpleX and Nostr/Marmot
transport pilots (`docs/transport-pilot.md`).

See [`SECURITY.md`](SECURITY.md) for the vulnerability disclosure policy and
threat model, [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution guidelines,
and [`CHANGELOG.md`](CHANGELOG.md) for release history.

## Licensing & authorship

Authored and maintained by **Tony Aly** ([tonyaly.com](https://tonyaly.com))
under the **Apache-2.0** license ([`LICENSE`](LICENSE)).
