# Threat model

This states what webcrypto-envelope protects, who can reach it, and which risks are accepted, so a security review rates findings against a stated scope instead of assuming the worst. Read it before rating a finding.

## What this protects

- **The published package `@stephenspage/webcrypto-envelope` on npm.** It is built from `src/index.ts` by `tsc` and published by `.github/workflows/release.yml` with npm provenance. Only `dist/` ships (`files` in `package.json`), and the package has no runtime dependencies.
- **The confidentiality and integrity of what callers encrypt with it.** The library wraps Web Crypto: PBKDF2-SHA-256 key derivation (`deriveKey`, 600,000 iterations by default), AES-256-GCM in an `iv:tag:ciphertext` base64 envelope (`encrypt`, `decrypt`), and `seal`/`open`, which encrypt under a fresh random key the caller delivers out of band.
- **No data or secrets of its own.** The library holds no state and stores nothing. The repository has no Actions secrets: npm publishing uses Trusted Publishing over OIDC, so there is no long-lived npm token.

## Who can supply input, and how far each is trusted

| Principal | Trust | Reaches the code through |
|---|---|---|
| Jacob Stephens (sole maintainer) | Full. The only account with write access, the only release approver and the only deployer. | Commits, tags, workflow dispatch, repository settings |
| thirdshift agents running as Jacob's account | Full, the same as the maintainer (unattended Harness sessions are trusted by design). | Pull requests reviewed by CI and the Security review |
| Whoever supplies envelopes and keys to an integrating app (a storage server holding ciphertext, the sender of a share link, an attacker who altered either) | Untrusted | `decrypt`, `open` and `importKey` in `src/index.ts` |
| The integrating application | Trusted to choose passwords, salts, iteration counts and key storage; see the accepted risks | Every exported function in `src/index.ts` |
| Other GitHub users | Untrusted | Issues and pull requests from forks, which run `.github/workflows/ci.yml` only; the release workflow never runs on a pull request |
| Upstream GitHub-owned actions (`actions/*`, `github/*`) and the npm registry | Trusted platform. A compromise of these is out of scope except as defence in depth. | CI and release workflows |
| Third-party actions and dependencies | Partly trusted. Pinning and lockfile integrity are expected. | `softprops/action-gh-release` in `release.yml`, `ossf/scorecard-action` in `scorecard.yml`, dev dependencies (`typescript`, `vitest`, `yaml`) in `package-lock.json` |
| The Web Crypto implementation (`globalThis.crypto.subtle`) | Trusted platform | The host browser or Node 18+ runtime |

## Boundaries this project enforces

- **Tampered or misdirected ciphertext fails closed.** `decrypt` and `open` authenticate with the 16-byte GCM tag and throw on a wrong key or any altered byte, so they never return unauthenticated plaintext.
- **Malformed input is rejected before Web Crypto sees it.** `decode` requires exactly three `:`-separated base64 parts and a 16-byte tag. `importKey` and `open` require the key to decode to exactly 32 bytes. `encrypt`, `decrypt` and `exportRawKey` require a secret AES-GCM `CryptoKey` of 256 bits.
- **Keys and IVs come from the platform CSPRNG.** `seal`, `randomKey`, `randomSalt` and every `encrypt` call use `crypto.getRandomValues`; each encryption gets a fresh 12-byte IV.
- **Derived keys are non-extractable by default.** `deriveKey` sets `extractable` only when the caller passes `extractable: true`.
- **Only a reviewed, matching tag can publish.** `release.yml` triggers only on a pushed `v*` tag and its job re-checks `refs/tags/v`. It runs in the `release` environment, which requires a reviewer and allows only `v*` tags. The "Protect v* release tags" ruleset restricts creating, moving and deleting those tags to repository admins. `scripts/release-preflight.mjs` refuses unless the tag equals `v` plus the `package.json` version and npm is at least 11.5.1 (needed for Trusted Publishing); `scripts/release-preflight.check.mjs` tests it in CI. Checkout runs with `persist-credentials: false`.

## Accepted risks (rate low or informational)

- **Single-maintainer release path.** A finding that requires a second account with write access who is not the release approver has no crossed boundary while Jacob is the only writer. Rate it low and note that it becomes relevant if a collaborator is added.
- **Upstream platform compromise.** A finding whose only path is a compromised or re-pointed GitHub-owned action tag, or a compromised npm CLI release, is defence in depth. Rate it low. Third-party actions pinned by mutable tag remain worth fixing at low.
- **Integrator misconfiguration.** The library validates only what the boundaries above list: envelope shape, tag length, raw key length and `CryptoKey` algorithm and size. It does not check password strength, salt length or reuse, or the `iterations` value, and it does not decide where keys are stored or how a `seal` key travels. A finding that needs the caller to pass a weak value there is low unless it shows the library weakening a value the caller chose correctly.
- **Documented limits in `README.md` "Security notes".** A `seal` link is the credential; GCM hides content, not size, timing or the fact that something was stored; persisting an extractable key trades at-rest protection for convenience. Findings that restate these are informational.
- **Random-IV usage limit.** Per NIST SP 800-38D, a key used with random 96-bit IVs should stay under 2^32 encryptions. The library does not count invocations; keeping under that bound is the caller's job.

## Out of scope

- Vendored and third-party code.
- The security of the Web Crypto implementation and the platform random number generator.
- Applications that integrate this package, including CreightonTracker, where it was extracted from.
- Denial of service from input sizes or iteration counts the caller chooses.
- Attacks that need access to Jacob's own devices or GitHub account.
