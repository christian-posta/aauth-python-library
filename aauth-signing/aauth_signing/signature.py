"""Signature header parsing and building (RFC 9421).

The Signature field is an RFC 8941 Dictionary whose members are Byte
Sequences. RFC 8941 Section 3.3.5 encodes a Byte Sequence with the standard
base64 alphabet and padding (RFC 4648 Section 4), not base64url.
"""

from typing import Optional

import http_sfv


def build_signature_header(signature_bytes: bytes, label: str = "sig") -> str:
    """Build Signature header per RFC 9421 Section 4.2.

    Args:
        signature_bytes: Raw signature bytes
        label: Signature label (default: "sig")

    Returns:
        Signature header value, e.g. ``sig=:3q2+7w==:``
    """
    field = http_sfv.Dictionary()
    field[label] = http_sfv.Item(bytes(signature_bytes))
    return str(field)


def parse_signature(header_value: str, label: Optional[str] = None) -> bytes:
    """Parse Signature header to extract signature bytes.

    The header is parsed as an RFC 8941 Dictionary. When *label* is given,
    the member with that label is used; otherwise the first member is used.

    Args:
        header_value: Signature header value
        label: Optional expected label

    Returns:
        Signature bytes

    Raises:
        ValueError: If the header is not a valid Dictionary, the label is
            missing, or the member is not a Byte Sequence
    """
    field = http_sfv.Dictionary()
    try:
        field.parse(header_value.encode("ascii"))
    except Exception as e:
        raise ValueError(f"Invalid Signature format: {header_value}") from e
    if not field:
        raise ValueError("Empty Signature header")

    if label is None:
        found_label = next(iter(field))
    elif label in field:
        found_label = label
    else:
        raise ValueError(f"Label mismatch: no Signature member named {label}")

    value = field[found_label].value
    if not isinstance(value, bytes):
        raise ValueError(f"Signature member {found_label} is not a Byte Sequence")
    return value
