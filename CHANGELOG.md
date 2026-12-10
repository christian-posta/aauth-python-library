# Changelog

All notable changes to `aauth` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Releases are tagged `aauth-vX.Y.Z`.

Changes to the signing library are in
[`aauth-signing/CHANGELOG.md`](aauth-signing/CHANGELOG.md).

## [Unreleased]

## [0.6.0] - 2026-12-10

### Breaking

- Requires `aauth-signing` 0.3.0, which changes the `Signature`
  header wire format. See its changelog. (#4)

### Fixed

- `verify_token` accepts `aud` as a one-element array and returns it as a
  string. Empty or multi-element arrays are rejected. (#6)
- Person tokens (`aa-person+jwt`) that contain `scope` or `account` are
  rejected (draft-11 §7.1.2). (#8)
- `RequestVerifier` reports an unusable `Signature-Key` (no member for the
  signature label, a quoted scheme, or `jwt` without its parameter) as
  `invalid_signature` instead of `invalid_jwt`. (#9)

### Added

- aauth-go v0.3.0 shared test vectors under `tests/vectors/aauth-go/`. (#4)

## [0.5.0] - 2026-10-06

- Implements draft-hardt-oauth-aauth-protocol-11: person tokens,
  presented-token binding, fully specified algorithms, signed body
  validation, updated discovery, deferred exchanges, mission hashes and
  revocation helpers.

Changes before 0.5.0 are in the git history.
