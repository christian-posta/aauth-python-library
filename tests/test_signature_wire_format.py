"""Signature header wire format (RFC 9421 Section 4.2, RFC 8941 Section 3.3.5).

Covers issue #3: the Signature member is a Byte Sequence, which RFC 8941
encodes as standard base64 with padding. The http-signature vectors from
aauth-go are produced by an independent implementation and use that form.
"""

from unittest import mock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aauth_signing import build_signature_header, parse_signature, sign_request
from aauth_signing import verifier as V
from aauth_signing.keys.jwk import jwk_to_public_key
from tests.aauth_go_vectors import cases


def test_build_uses_standard_base64_with_padding():
    # 0xfb 0xff is "+/8=" in standard base64 and "-_8" in base64url.
    assert build_signature_header(b"\xfb\xff") == "sig=:+/8=:"
    assert build_signature_header(b"\xfb\xff", label="sig1") == "sig1=:+/8=:"


@pytest.mark.parametrize("raw", [b"\xfb\xff", bytes(range(64)), b"\xff" * 64])
def test_round_trip(raw):
    assert parse_signature(build_signature_header(raw), label="sig") == raw


def test_parse_rejects_base64url():
    with pytest.raises(ValueError):
        parse_signature("sig=:-_8:")


def test_parse_selects_member_by_label():
    header = "sig1=:YQ==:, sig=:Yg==:"
    assert parse_signature(header, label="sig") == b"b"
    assert parse_signature(header, label="sig1") == b"a"
    with pytest.raises(ValueError):
        parse_signature(header, label="other")


def test_parse_rejects_non_byte_sequence():
    with pytest.raises(ValueError):
        parse_signature('sig="not bytes"')


def test_sign_request_emits_rfc8941_byte_sequence():
    key = Ed25519PrivateKey.generate()
    headers = {}
    out = sign_request("GET", "https://resource.example/x", headers, None, key)
    value = out["Signature"]
    assert value.startswith("sig=:") and value.endswith(":")
    assert "-" not in value and "_" not in value
    assert len(parse_signature(value, label="sig")) == 64


def _public(jwk):
    return jwk_to_public_key({k: v for k, v in jwk.items() if k != "d"})


@pytest.mark.parametrize("case", cases("http-signature.json"))
def test_aauth_go_http_signature_vectors(case):
    """Verify the aauth-go http-signature vectors.

    The vectors carry a placeholder agent token, so the jwt scheme key
    lookup is stubbed to return the vector's signing key. The clock is set
    relative to the signature's created parameter, as the vectors describe.
    """
    req = case["request"]
    tamper = case.get("tamper") or {}
    check = case.get("verify") or {}
    method = tamper.get("method") or req["method"]
    url = tamper.get("url") or req["url"]
    headers = dict(req.get("headers", {}))
    headers.update(tamper.get("headers", {}))
    signed = case["signed"]
    headers.update(
        {k: v for k, v in signed.items() if k not in ("Signature", "Signature-Input")}
    )
    body = tamper.get("body", req.get("body"))
    body = body.encode() if body is not None else None
    created = int(signed["Signature-Input"].split("created=")[1])

    required = None
    if check.get("require_body_coverage"):
        required = [
            "@method", "@authority", "@path", "signature-key",
            "content-digest", "content-type",
        ]
    if check.get("required_components"):
        required = ["@method", "@authority", "@path", "signature-key"]
        required += check["required_components"]

    key = _public(case["signing_key"])
    try:
        with mock.patch.object(
            V.time, "time", return_value=created + check.get("at_offset", 0)
        ), mock.patch.object(V, "_verify_jwt_scheme", return_value=key):
            ok = V.verify_signature(
                method, url, headers, body,
                signed["Signature-Input"], signed["Signature"],
                headers["Signature-Key"],
                jwks_fetcher=lambda *a: {},
                required_components=required,
                signature_window=check.get("window_seconds", 60),
            )
        got = "valid" if ok else "invalid_signature"
    except V.SignatureError as e:
        got = e.error_code
    assert got == case["expect"]
