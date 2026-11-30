"""Signature-Key member selection by label (draft-hardt-httpbis-signature-key-09 §3).

Signature-Key is an RFC 8941 Dictionary and may carry one member per
signature label. The verifier must use the member whose label matches the
one in Signature-Input, not the first member, and the member's value must be
a token naming the scheme.
"""

import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import aauth
from aauth_signing import (
    build_signature_header,
    parse_signature_key,
    sign_request,
    signature_input_label,
    verify_signature,
)
from aauth_signing.keys.jwk import public_key_to_jwk
from aauth_signing.signature_base import build_signature_base
from aauth_signing.signer import _sign_with_key
from tests.aauth_go_vectors import cases


@pytest.mark.parametrize("case", cases("signature-key.json", lambda c: "scheme" in c))
def test_aauth_go_signature_key_parse(case):
    parsed = parse_signature_key(case["header"], label="sig")
    assert parsed["label"] == "sig"
    assert parsed["scheme"] == case["scheme"]
    for name, value in case["params"].items():
        assert parsed["params"][name] == value


@pytest.mark.parametrize("case", cases("signature-key.json", lambda c: "scheme" not in c))
def test_aauth_go_signature_key_unparseable_for_label_sig(case):
    with pytest.raises(ValueError):
        parse_signature_key(case["header"], label="sig")


@pytest.mark.parametrize(
    "case",
    cases("signature-key.json", lambda c: c.get("error") == "unsupported_scheme"),
)
def test_aauth_go_signature_key_scheme_not_allowed_for_agents(case):
    now = int(time.time())
    headers = {
        "Signature-Input": f'sig=("@method" "@authority" "@path" "signature-key");created={now}',
        "Signature": "sig=:AAAA:",
        "Signature-Key": case["header"],
    }
    verifier = aauth.RequestVerifier(
        {"resource.example"}, jwks_fetcher=lambda *a: {"keys": []}
    )
    result = verifier.verify_request("GET", "https://resource.example/api", headers)
    assert result["valid"] is False
    assert result["error_code"] == "unsupported_scheme"


def test_without_label_first_member_is_returned():
    header = 'sig1=hwk;kty="OKP", sig=jwt;jwt="a.b.c"'
    assert parse_signature_key(header)["label"] == "sig1"
    assert parse_signature_key(header, label="sig")["scheme"] == "jwt"


def test_quoted_scheme_is_rejected():
    with pytest.raises(ValueError):
        parse_signature_key('sig="jwt";jwt="x"', label="sig")


def test_legacy_inner_list_form_still_parses():
    parsed = parse_signature_key('sig=(scheme=hwk kty="OKP" crv="Ed25519" x="abc")')
    assert parsed["scheme"] == "hwk" and parsed["params"]["x"] == "abc"


def test_signature_input_label():
    assert signature_input_label('sig=("@method");created=1') == "sig"
    with pytest.raises(ValueError):
        signature_input_label('a=("@method"), b=("@path")')


def test_verifier_uses_member_with_signature_input_label():
    """A request whose Signature-Key has an unrelated member first verifies."""
    key = Ed25519PrivateKey.generate()
    other = public_key_to_jwk(Ed25519PrivateKey.generate().public_key())
    url = "https://resource.example/api/documents"
    out = sign_request("GET", url, {}, None, key)

    signature_key = (
        f'sig1=hwk;kty="OKP";crv="Ed25519";x="{other["x"]}";alg="Ed25519", '
        + out["Signature-Key"]
    )
    params = out["Signature-Input"].split("=", 1)[1]
    base = build_signature_base(
        method="GET",
        authority="resource.example",
        path="/api/documents",
        query=None,
        headers={"Signature-Key": signature_key},
        body=None,
        signature_key_header=signature_key,
        covered_components=["@method", "@authority", "@path", "signature-key"],
        signature_params=params,
    )
    signature = build_signature_header(_sign_with_key(key, base.encode()), label="sig")
    headers = {"Signature-Key": signature_key}
    assert verify_signature(
        "GET", url, headers, None, out["Signature-Input"], signature, signature_key
    )


def _signed_request():
    key = Ed25519PrivateKey.generate()
    url = "https://resource.example/api/documents"
    out = sign_request("GET", url, {}, None, key)
    return url, out


def test_signature_without_input_label_does_not_verify():
    url, out = _signed_request()
    signature = out["Signature"].replace("sig=", "other=", 1)
    assert not verify_signature(
        "GET", url, {"Signature-Key": out["Signature-Key"]}, None,
        out["Signature-Input"], signature, out["Signature-Key"],
    )


def test_signature_key_without_input_label_does_not_verify():
    url, out = _signed_request()
    signature_key = out["Signature-Key"].replace("sig=", "other=", 1)
    assert not verify_signature(
        "GET", url, {"Signature-Key": signature_key}, None,
        out["Signature-Input"], out["Signature"], signature_key,
    )
