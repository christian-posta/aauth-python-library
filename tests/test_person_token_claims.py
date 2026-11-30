"""Person tokens must not carry scope or account (draft -11 §7.1.2).

A person token identifies the person to one resource and grants nothing;
scope and account belong in auth tokens. A verifier that accepts them could
treat a person token as an authorization.
"""

import time
from unittest import mock

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aauth.errors import TokenError
from aauth.keys.jwk import public_key_to_jwk
from aauth.tokens.common import encode_jwt, verify_token
from aauth.tokens.person_token import verify_person_token
from tests.aauth_go_vectors import cases


@pytest.mark.parametrize(
    "case",
    cases("jwt.json", lambda c: c["name"] == "person token carrying scope is rejected"),
)
def test_aauth_go_person_token_with_scope_is_rejected(case):
    jwks = {"keys": [{k: v for k, v in case["signing_key"].items() if k != "d"}]}
    iat = pyjwt.decode(case["token"], options={"verify_signature": False})["iat"]
    with mock.patch("time.time", return_value=iat + 1):
        with pytest.raises(TokenError, match="scope or account"):
            verify_token(
                case["token"], lambda *a, **k: jwks, expected_aud=case["audience"]
            )


@pytest.mark.parametrize(
    "case", cases("jwt.json", lambda c: c["name"] == "person token")
)
def test_aauth_go_person_token_without_scope_still_verifies(case):
    jwks = {"keys": [{k: v for k, v in case["signing_key"].items() if k != "d"}]}
    iat = pyjwt.decode(case["token"], options={"verify_signature": False})["iat"]
    with mock.patch("time.time", return_value=iat + 1):
        claims = verify_token(
            case["token"], lambda *a, **k: jwks, expected_aud=case["audience"]
        )
    assert "scope" not in claims and "account" not in claims


def _token(typ, dwk, **extra):
    key = Ed25519PrivateKey.generate()
    jwk = dict(public_key_to_jwk(key.public_key()), kid="k1")
    now = int(time.time())
    claims = {
        "iss": "https://ps.example",
        "dwk": dwk,
        "aud": "https://resource.example",
        "sub": "user-1",
        "jti": "j1",
        "iat": now,
        "exp": now + 600,
        "cnf": {"jwk": public_key_to_jwk(Ed25519PrivateKey.generate().public_key())},
        **extra,
    }
    return encode_jwt(claims, key, "k1", typ), {"keys": [jwk]}


@pytest.mark.parametrize(
    "extra",
    [{"scope": "data.read"}, {"account": "alice@example.com"}, {"scope": ""}],
)
def test_person_token_with_scope_or_account_is_rejected(extra):
    token, jwks = _token("aa-person+jwt", "aauth-person.json", **extra)
    with pytest.raises(TokenError, match="scope or account"):
        verify_person_token(token, lambda *a: jwks)


def test_auth_token_may_carry_scope():
    token, jwks = _token(
        "aa-auth+jwt", "aauth-person.json", ps="https://ps.example", scope="data.read"
    )
    assert verify_token(token, lambda *a: jwks)["scope"] == "data.read"
