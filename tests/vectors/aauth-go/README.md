# aauth-go test vectors

The JSON files in this directory are verbatim copies of the shared AAuth test
vectors published with the Go reference implementation:

- Source: https://github.com/aauth-dev/aauth-go, directory `testdata/vectors/`
- Version: tag `v0.3.0` (commit 5aff16d165c07efd978762e750390ced6b4a9eb7)
- Drafts covered: draft-hardt-oauth-aauth-protocol-11,
  draft-hardt-httpbis-signature-key-09
- License: MIT, Copyright (c) 2026 AAuth. See `LICENSE` in this directory.

Do not edit the JSON files by hand. To update them, copy the files from a newer
aauth-go tag and record the tag and commit above. The SHA-256 digests of the
v0.3.0 files are listed in `SHA256SUMS`; `tests/aauth_go_vectors.py` checks
the digest of every file it loads, so a local edit fails loudly.
