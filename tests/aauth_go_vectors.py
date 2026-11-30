"""Loader for the aauth-go shared test vectors in tests/vectors/aauth-go/.

The vectors are verbatim copies from the Go reference implementation (MIT,
Copyright (c) 2026 AAuth); see tests/vectors/aauth-go/README.md.
"""

import hashlib
import json
from pathlib import Path

import pytest

VECTOR_DIR = Path(__file__).parent / "vectors" / "aauth-go"

# SHA-256 of the files as published in aauth-go v0.3.0.
SHA256 = {
    "http-signature.json": "d37870542ce41136e80e2e170483ebfa31e6ab6f1a5ae56f7aa960b43173b691",
    "jwt.json": "5778abc224a1774f45d228d37039c293db51989a7ab7981cf755be47a446cfe0",
    "signature-key.json": "ab8aea985d7d3a10595aa774192f76db6998f26abc2a1acc4cb2de0cbd3375e8",
}


def load(name):
    """Return the parsed vector file after checking its digest."""
    raw = (VECTOR_DIR / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA256[name], f"{name} was modified"
    return json.loads(raw)


def cases(name, select=None):
    """Return pytest params for every case in *name*, optionally filtered."""
    out = []
    for i, case in enumerate(load(name)["cases"]):
        if select is not None and not select(case):
            continue
        label = case.get("name") or case.get("header") or case.get("input") or i
        out.append(pytest.param(case, id=f"{i}-{str(label)[:48]}"))
    return out
