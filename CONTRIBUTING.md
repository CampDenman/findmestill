# Contributing to FindMeStill

Contributions are welcome under the **Apache-2.0** license.

## Design principles

1. **Zero npm dependencies.** Everything runs natively on Web Crypto + Node.js
   24+ and standard browsers. Do not add runtime or build dependencies.
2. **Canonical wire encodings.** Reject non-canonical base64url, alternate JWS
   headers, UTF-8 BOMs, redirects, credentials, and ambiguous URLs.
3. **Cross-implementation conformance.** Every wire rule in
   `public/spec/discovery-v0.1.md` and `public/spec/contact-book-v1.md` must be
   backed by deterministic Python-issued fixtures in `public/fixtures/` and
   verified by independent Node and browser checks.
4. **SPDX headers.** Include `// SPDX-License-Identifier: Apache-2.0` (or `#`)
   at the top of every authored source file.

## Local verification

Use Node.js 24+, Python 3, and OpenSSL 3:

```sh
npm ci --offline --ignore-scripts
npm test
npm run build
```

To run the full two-person offline-recovery browser exercise (requires local
Playwright + Chrome):

```sh
node checks/discovery-recovery-browser.mjs
```

To regenerate the conformance fixtures with an isolated Python environment
containing `cryptography`:

```sh
python3 test/issue_vectors.py > public/fixtures/discovery-v0.1.json
python3 test/issue_vectors.py --predecessor > public/fixtures/discovery-predecessor-v0.1.json
python3 test/issue_book_vector.py > public/fixtures/contact-book-v1.json
```

Never use the public RFC 8032 test keys for real identities.
