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

Vulnerabilities inside OpenSSL's underlying FIPS 203/204/205 or classical primitives should be
reported upstream to OpenSSL / Node.js.

## Reporting a Vulnerability

Please report security issues privately using GitHub Security Advisories on
`gregmking/counterpoise`, or by email to `mail@gregmking.com`. Include a minimal reproduction
(or a failing test case) if possible.
