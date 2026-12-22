# Changelog

All notable changes to FindMeStill are documented in this file.

## 1.0.0

First stable release of the FindMeStill Discovery v0.1 protocol, zero-dependency
verifier library, offline CLI, encrypted contact-book recovery, searchable page
generator, and hardened reference PWA/server.

### Protocol & Security
- **Discovery v0.1 (`findmestill-card-v0.1`)**: Ed25519 compact JWS contact
  cards bound to RFC 7638 JWK thumbprint IDs (`fms1-...`), monotonic signed
  chains up to 64 revisions, backup-assisted domain relocation, pinned
  predecessor fork detection, and strict canonical HTTPS locator validation.
- **Contact Book v1 (`findmestill.contact-book.v1`)**: AES-256-GCM encrypted
  offline contact export/restore with 256-bit random recovery codes, AAD header
  binding, strict UTF-8 / no-BOM decoding, and direct key import with zeroed
  intermediate key buffers.
- **Hardened reference server (`server.mjs`)**: canonical path & `realpath`
  symlink containment, dotfile and path-traversal refusal, full security header
  suite (`CSP`, `X-Frame-Options`, `COOP`, `CORP`, `Permissions-Policy`),
  `/healthz` liveness endpoint, HTTP DoS timeouts, and graceful shutdown.
- **Offline PWA shell (`service-worker.js`, `build.mjs`)**: SHA-256 Subresource
  Integrity pinning on every cached and evicted shell asset, with zero
  credentials or redirects.

### Library, CLI & UX
- **Package & TypeScript types**: clean ESM subpath exports (`findmestill`,
  `findmestill/discovery`, `findmestill/contact-book`,
  `findmestill/publish-page`, `findmestill/server`), `findmestill` CLI binary
  (`keygen`, `issue`, `verify`, `inspect`, `publish-page`, `resolve`, `refresh`,
  `--help`, `--version`), and full `types/index.d.ts` declarations — with **zero
  npm dependencies**.
- **Browser verifier improvements**: per-contact removal with Web Locks
  serialization, one-click recovery code copy, and fault-tolerant contact-book
  export that skips corrupt local storage entries rather than failing backup.
- **Release engineering**: GitHub Actions CI, zero-dependency lockfile enforcement, CodeQL, deterministic reproducible tarball/checksum builds with SLSA build-provenance attestations, and native integration with [Freeholder](https://github.com/CampDenman/freeholder).
