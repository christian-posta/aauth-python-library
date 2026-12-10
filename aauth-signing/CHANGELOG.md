# Changelog

All notable changes to `aauth-signing` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Releases are tagged
`aauth-signing-vX.Y.Z`.

## [Unreleased]

## [0.3.0] - 2026-12-10

### Breaking

- The `Signature` header encodes the signature as an RFC 8941 Byte Sequence
  (standard base64 with padding), as RFC 9421 §4.2 requires. Earlier versions
  sent unpadded base64url. The parser is strict: a verifier on this version
  rejects signatures from agents on 0.2.x or earlier. Upgrade agents and
  resources together. (#4)
- `parse_signature_key` rejects a quoted scheme (`sig="jwt"`); the scheme must
  be a token. Verification rejects a `Signature-Input` with more than one
  member. (#7)

### Fixed

- ECDSA (ES256/ES384) signatures are emitted as raw `r || s` (64/96 bytes), as
  RFC 9421 §3.3.4/§3.3.5 require, not DER. The verifier still accepts DER.
  (#5)
- `Signature-Key` is parsed as an RFC 8941 Dictionary, and the member whose
  label matches `Signature-Input` is used; other members are ignored. The
  legacy inner-list form is still accepted. (#7)

### Added

- `signature_input_label()` returns the label from a `Signature-Input`
  header. `parse_signature_key()` takes an optional `label`. (#7)

## [0.2.0] - 2026-10-06

- Updated for draft-hardt-oauth-aauth-protocol-11.

Changes before 0.2.0 are in the git history.
