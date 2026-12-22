# Security Policy

FindMeStill is a cryptographic protocol and zero-dependency reference client for
portable contact discovery (`findmestill-card-v0.1`) and encrypted offline
contact-book recovery (`findmestill.contact-book.v1`). Security reports are
handled with priority.

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report privately via GitHub's **"Report a vulnerability"** button on the
repository's Security tab, or email **tony@paradisemodern.com** with the subject
line `[SECURITY] FindMeStill`. You will receive an acknowledgement within 72
hours.

## Supported versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes — active security and bug fixes |
| `main` | Yes — active development |
| `< 1.0.0` (drafts / prototypes) | No — upgrade to `1.0.x` |

## Scope & trust boundaries

In scope:
- Discovery v0.1 verification, chain continuity, fork detection, and locator
  validation (`public/discovery.mjs`)
- Encrypted contact-book export and restore (`public/contact-book.mjs`)
- Searchable contact page HTML/text generation (`public/publish-page.mjs`)
- Offline service worker Subresource Integrity enforcement (`service-worker.js`, `build.mjs`)
- Reference CLI (`client.mjs`) and HTTP/HTTPS static server (`server.mjs`)

Explicit protocol limits (documented in `public/spec/discovery-v0.1.md` and
`public/spec/contact-book-v1.md`):
- **Offline root key custody:** Compromise of an Ed25519 root private key allows
  the holder to sign valid moves. Keep root keys offline and never upload them
  to web servers.
- **Public routing metadata:** Signed contact cards and `/fms` pages are
  intentionally public. Contact books protect local lists at rest with a fresh
  256-bit AES-GCM key; file size and possession remain observable.
- **Server-side SSRF responsibility:** The browser and CLI fetch user-supplied
  HTTPS locators directly. Server-side adapters (such as Freeholder) must never
  issue unrestricted outbound requests on untrusted locators; validate DNS/IP
  egress, reject redirects, and bound bytes and time.
- **Zero runtime dependencies:** The reference package intentionally maintains
  zero npm runtime or development dependencies.
