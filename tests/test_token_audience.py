"""Token aud as a string or as an array with one element (RFC 7519 4.1.3).

aauth-go issues resource, auth and person tokens with ``aud`` as a
one-element array. RFC 7519 allows both forms; AAuth tokens have a single
audience, so both forms must verify and arrays with more or fewer elements
must not.
"""

import time
from unittest import mock

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aauth.errors import TokenError
from aauth.keys.jwk import public_key_to_jwk
from aauth.tokens.common import encode_jwt, single_audience, verify_token
from tests.aauth_go_vectors import cases

PERSON_SCOPE_VECTOR = "person token carrying scope is rejected"


def _jwks(case):
    key = case["signing_key"]
    return {"keys": [{k: v for k, v in key.items() if k != "d"}]}


def _verify_vector(case):
    iat = pyjwt.decode(case["token"], options={"verify_signature": False})["iat"]
    jwks = _jwks(case)
    with mock.patch("time.time", return_value=iat + 1):
        return verify_token(
            case["token"], lambda *a, **k: jwks, expected_aud=case.get("audience")
        )


@pytest.mark.parametrize("case", cases("jwt.json", lambda c: "reject" not in c))
def test_aauth_go_valid_tokens_verify(case):
    claims = _verify_vector(case)
    assert claims["jti"] == case["claims"]["jti"]
    if "aud" in case["claims"]:
        assert claims["aud"] == case["claims"]["aud"][0]


# The person-token scope vector is handled by the person token change; it
# relies on aud arrays verifying first.
@pytest.mark.parametrize(
    "case",
    cases("jwt.json", lambda c: "reject" in c and c["name"] != PERSON_SCOPE_VECTOR),
)
def test_aauth_go_invalid_tokens_rejected(case):
    with pytest.raises(Exception):
        _verify_vector(case)


@pytest.mark.parametrize(
    "value", ["https://resource.example", ["https://resource.example"]]
)
def test_single_audience_accepts_string_and_one_element_array(value):
    assert single_audience(value) == "https://resource.example"


@pytest.mark.parametrize(
    "value",
    [
        [],
        ["https://resource.example", "https://other.example"],
        [["https://resource.example"]],
        ["https://Resource.example"],
        None,
    ],
)
def test_single_audience_rejects_other_values(value):
    with pytest.raises(TokenError):
        single_audience(value)


def _person_token(aud):
    key = Ed25519PrivateKey.generate()
    jwk = dict(public_key_to_jwk(key.public_key()), kid="k1")
    now = int(time.time())
    claims = {
        "iss": "https://ps.example",
        "dwk": "aauth-person.json",
        "aud": aud,
        "sub": "user-1",
        "jti": "j1",
        "iat": now,
        "exp": now + 600,
        "cnf": {"jwk": public_key_to_jwk(Ed25519PrivateKey.generate().public_key())},
    }
    token = encode_jwt(claims, key, "k1", "aa-person+jwt")
    return token, {"keys": [jwk]}


def test_multi_element_array_is_not_matched_against_expected_aud():
    token, jwks = _person_token(["https://resource.example", "https://other.example"])
    with pytest.raises(TokenError):
        verify_token(token, lambda *a: jwks, expected_aud="https://resource.example")


def test_one_element_array_is_returned_as_string():
    token, jwks = _person_token(["https://resource.example"])
    claims = verify_token(token, lambda *a: jwks, expected_aud="https://resource.example")
    assert claims["aud"] == "https://resource.example"


def test_audience_mismatch_still_rejected():
    token, jwks = _person_token(["https://other.example"])
    with pytest.raises(TokenError):
        verify_token(token, lambda *a: jwks, expected_aud="https://resource.example")
