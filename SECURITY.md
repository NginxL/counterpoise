# Security Policy

## Scope & Audit Status

Counterpoise is an **unaudited reference implementation** of a policy-enforcement and composition
layer built on top of Node.js's native `node:crypto` (OpenSSL >= 3.5) primitives. It does not
implement custom cryptographic math.

Until it has received independent cryptographic review, treat it as suitable for evaluation,
prototyping, CI cryptographic policy checks, and reference architectures rather than protecting
high-value production secrets without review.

Security issues in scope for this repository include:

- Bypassing a local `CryptoPolicy` (e.g., policy downgrade via untrusted header metadata, fake
  assumption diversity, revoked/expired key acceptance, or plaintext release before policy
  enforcement).
- Signature stripping, KEM component stripping, transcript malleability, Merkle second-preimage or
  item-swap flaws, or cross-context replay in `cp.sig.v1`, `cp.proof.v1`, or `cp.env.v1`.
- Key-type or curve-confusion bugs in `NodeCryptoProvider`.
- Audit mode allowing something it should block (revoked or not-yet-valid keys, artifacts with no
  trusted algorithm, or any new non-compliant signature or envelope).

The known limitations listed in the README and in SPEC.md, Section 2.1 (the shared SHA3-256
dependency, AES-GCM not being key-committing, the unproven KEM combiner, unauthenticated envelope
header fields, transcripts committing to key IDs rather than key hashes, unblinded Merkle proofs)
are documented design limitations, not vulnerabilities. Showing that one of them is exploitable in
a way the documentation does not describe is in scope.

Vulnerabilities inside OpenSSL's underlying FIPS 203/204/205 or classical primitives should be
reported upstream to OpenSSL / Node.js.

## Reporting a Vulnerability

Please report security issues privately using GitHub Security Advisories on
`gregmking/counterpoise`, or by email to `mail@gregmking.com`. Include a minimal reproduction
(or a failing test case) if possible.

This is a single-maintainer project. The aim is to acknowledge reports within 7 days and to agree
a disclosure timeline with the reporter, normally no more than 90 days. Fixes land in the
`CHANGELOG.md`, crediting the reporter unless they prefer otherwise.

## Supported Versions

Only the latest published `0.x` release receives fixes. Wire formats keep their meaning within a
version label (`cp.sig.v1`, `cp.env.v1`, `cp.proof.v1`), so a fix never changes how an existing
valid `v1` artifact verifies or opens, except to reject one that should never have been accepted.

## Verifying Releases

Releases from `0.5.0` on are published from GitHub Actions with npm provenance attestations. Check
them with `npm audit signatures`, or on the package's npm page.
