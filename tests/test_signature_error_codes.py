"""Error codes for unusable Signature-Key headers (Signature-Key-09 §5.1).

The aauth-go signature-key vectors expect invalid_signature when the member
for the signature label is missing, its scheme is not a token, or the jwt
scheme lacks its jwt parameter, and unsupported_scheme when an agent request
uses a scheme other than jwt. RequestVerifier reported invalid_jwt or a
generic error for the first group.
"""

import time

import pytest

import aauth
from tests.aauth_go_vectors import cases


def _verify(signature_key):
    now = int(time.time())
    headers = {
        "Signature-Input": f'sig=("@method" "@authority" "@path" "signature-key");created={now}',
        "Signature": "sig=:AAAA:",
        "Signature-Key": signature_key,
    }
    verifier = aauth.RequestVerifier(
        {"resource.example"}, jwks_fetcher=lambda *a: {"keys": []}
    )
    return verifier.verify_request("GET", "https://resource.example/api", headers)


@pytest.mark.parametrize("case", cases("signature-key.json", lambda c: "error" in c))
def test_aauth_go_signature_key_error_codes(case):
    result = _verify(case["header"])
    assert result["valid"] is False
    assert result["error_code"] == case["error"]


def test_missing_signature_key_is_invalid_signature():
    assert _verify("")["error_code"] == "invalid_signature"


def test_malformed_signature_input_is_invalid_signature():
    result = aauth.RequestVerifier(
        {"resource.example"}, jwks_fetcher=lambda *a: {"keys": []}
    ).verify_request(
        "GET",
        "https://resource.example/api",
        {"Signature-Input": "not a dictionary(", "Signature-Key": 'sig=jwt;jwt="a.b.c"'},
    )
    assert result["error_code"] == "invalid_signature"
