# Security Policy

## Scope

Counterpoise is a composition and policy-enforcement layer built on top of Node.js's native
`node:crypto` (OpenSSL >= 3.5) primitives. It does not implement custom cryptographic math.

Security issues in scope for this repository include:

- Bypassing a local `CryptoPolicy` (e.g., policy downgrade via untrusted header metadata, fake
  assumption diversity, or plaintext release before policy enforcement).
- Signature stripping, KEM component stripping, transcript malleability, or cross-context replay in
  the `cp.sig.v1` or `cp.env.v1` wire formats.
- Key-type or curve-confusion bugs in `NodeCryptoProvider`.

Vulnerabilities inside OpenSSL's underlying FIPS 203/204/205 or classical primitives should be
reported upstream to OpenSSL / Node.js.

## Reporting a Vulnerability

Please report security issues privately using GitHub Security Advisories on
`gregmking/counterpoise`, or by email to `mail@gregmking.com`. Include a minimal reproduction
(or a failing test case) if possible.
