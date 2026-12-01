"""ECDSA signature values are r || s (RFC 9421 Sections 3.3.4 and 3.3.5).

RFC 9421 defines ecdsa-p256-sha256 and ecdsa-p384-sha384 signature values as
the concatenation of the big-endian integers r and s, each padded to the
curve size (32 or 48 bytes). The cryptography library returns DER, which
other implementations such as aauth-go reject.
"""

import base64

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from aauth_signing import parse_signature, sign_request, verify_signature
from aauth_signing.keys.jwk import jwk_to_public_key
from aauth_signing.signature_base import build_signature_base
from tests.aauth_go_vectors import load


def _es256_vector():
    return next(
        c for c in load("http-signature.json")["cases"]
        if c["signing_key"]["kty"] == "EC"
    )


def _private_from_jwk(jwk):
    d = int.from_bytes(base64.urlsafe_b64decode(jwk["d"] + "=="), "big")
    return ec.derive_private_key(d, ec.SECP256R1())


def _verify_raw(public_key, raw, message, hash_alg):
    size = len(raw) // 2
    der = encode_dss_signature(
        int.from_bytes(raw[:size], "big"), int.from_bytes(raw[size:], "big")
    )
    public_key.verify(der, message, ec.ECDSA(hash_alg))


def _signature_base(out, headers, method, url, body=None):
    from urllib.parse import urlparse

    u = urlparse(url)
    params = out["Signature-Input"].split("=", 1)[1]
    components = [
        c.strip('"') for c in params[params.index("(") + 1 : params.index(")")].split()
    ]
    return build_signature_base(
        method=method,
        authority=u.netloc,
        path=u.path or "/",
        query=u.query or None,
        headers=headers,
        body=body,
        signature_key_header=out["Signature-Key"],
        covered_components=components,
        signature_params=params,
    ).encode()


@pytest.mark.parametrize(
    "curve,hash_alg,size",
    [(ec.SECP256R1(), hashes.SHA256(), 64), (ec.SECP384R1(), hashes.SHA384(), 96)],
)
def test_sign_request_emits_r_concat_s(curve, hash_alg, size):
    key = ec.generate_private_key(curve)
    headers = {}
    url = "https://resource.example/api/documents"
    out = sign_request("GET", url, headers, None, key)
    raw = parse_signature(out["Signature"], label="sig")
    assert len(raw) == size
    _verify_raw(key.public_key(), raw, _signature_base(out, headers, "GET", url), hash_alg)


def test_vector_key_matches_aauth_go_format():
    """Sign with the ES256 key from the aauth-go vectors.

    ES256 signatures are randomized, so the vector cannot be reproduced byte
    for byte. Instead check that the vector's signature and ours have the
    same shape: 64 bytes of r || s that verify against the public key.
    """
    case = _es256_vector()
    go_sig = case["signed"]["Signature"]
    go_raw = base64.b64decode(go_sig[len("sig=:") : -1])
    assert len(go_raw) == 64

    key = _private_from_jwk(case["signing_key"])
    pub = jwk_to_public_key({k: v for k, v in case["signing_key"].items() if k != "d"})
    headers = {"Content-Type": "application/json"}
    body = case["request"]["body"].encode()
    url = case["request"]["url"]
    out = sign_request(
        "POST", url, headers, body, key,
        additional_signature_components=["content-digest", "content-type"],
    )
    raw = parse_signature(out["Signature"], label="sig")
    assert len(raw) == len(go_raw)
    _verify_raw(pub, raw, _signature_base(out, headers, "POST", url, body), hashes.SHA256())


def test_round_trip_with_own_verifier():
    key = ec.generate_private_key(ec.SECP256R1())
    headers = {}
    url = "https://resource.example/api/documents"
    out = sign_request("GET", url, headers, None, key)
    headers.update(out)
    assert verify_signature(
        "GET", url, headers, None,
        out["Signature-Input"], out["Signature"], out["Signature-Key"],
    )
