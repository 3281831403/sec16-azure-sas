"""Azure Blob service SAS: parse, canonical, sign, window, emit.

The chain is fixed as ``parse -> canonical -> sign -> window -> emit``.
Every stage returns a stage record carrying ``state``/``stage``/``stages``;
malformed input raises :class:`ValueError`.  A failure stops the chain at the
stage where it occurred, keeps only the stage record up to that stage and never
produces an audit record.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
from datetime import datetime

ERROR = "invalid sas token"

STAGES = ("parse", "canonical", "sign", "window", "emit")

# Fixed vocabulary.  PERMISSION_ORDER is both the allowed alphabet and the
# required ordering of the permission field.
VERSIONS = ("2020-12-06", "2021-08-06", "2022-11-02")
PERMISSION_ORDER = "racwdxltmeop"
MAX_PERMISSION_LEN = 11  # 口径: 权限一至十一位

PROTOCOLS = ("https", "https,http")
RESOURCES = ("b", "c")

ACCOUNT_SUFFIX = ".blob.core.windows.net"
MAX_URL_LEN = 4096
MAX_BLOB_LEN = 1024
MAX_WINDOW = 7 * 24 * 3600  # 604800 seconds: start/expiry span at most 7 days
SIGNATURE_LEN = 44
KEY_BYTES = 32
SIGNATURE_BYTES = 32

REQUIRED = ("sv", "sr", "sp", "se", "sig")
OPTIONAL = ("st", "spr", "sip")
BUNDLE_KEYS = ("url", "key", "now")

ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
ACCOUNT_RE = re.compile(r"^[a-z0-9]{3,24}$")
CONTAINER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
BLOB_RE = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@/-]{1,%d}$" % MAX_BLOB_LEN)
SIP_RE = re.compile(
    r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?$"
)
STANDARD_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

# Back-compat aliases for the scaffold's module-level names.
B64 = STANDARD_B64_RE
MAX_KEY = SIGNATURE_LEN
MAX_BLOB = MAX_BLOB_LEN
MAX_SIP = 43


def _fail():
    raise ValueError(ERROR)


def _parse_utc(value):
    """Parse the fixed-format zero-offset timestamp ``YYYY-MM-DDTHH:MM:SSZ``."""
    if not isinstance(value, str) or ISO_RE.match(value) is None:
        _fail()
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        _fail()


def _decode_b64_32(value):
    """Validate a standard-base64 token carrying exactly 32 bytes.

    The text must use the standard alphabet (never base64url), be 44
    characters with canonical padding, decode to exactly 32 bytes and
    re-encode to the identical string (which also rejects dirty padding
    bits and non-canonical spellings).
    """
    if not isinstance(value, str) or STANDARD_B64_RE.match(value) is None:
        _fail()
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        _fail()
    if len(raw) != KEY_BYTES or len(value) != SIGNATURE_LEN:
        _fail()
    if base64.b64encode(raw).decode("ascii") != value:
        _fail()
    return raw


def _parse_sip(value):
    """Validate an optional dotted-quad address range, optionally CIDR-masked."""
    match = SIP_RE.match(value) if isinstance(value, str) else None
    if match is None:
        _fail()
    octets = tuple(int(match.group(i)) for i in range(1, 5))
    if any(octet > 255 for octet in octets):
        _fail()
    mask = match.group(5)
    if mask is not None and not 0 <= int(mask) <= 32:
        _fail()


def profile():
    """Report the SAS vocabulary and the window budgets."""
    return {
        "stages": list(STAGES),
        "versions": list(VERSIONS),
        "permissions": PERMISSION_ORDER,
        "protocols": list(PROTOCOLS),
        "resources": list(RESOURCES),
        "max_window": MAX_WINDOW,
        "required": list(REQUIRED),
        "optional": list(OPTIONAL),
    }


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "account": None,
        "audit": [],
    }


def parse_sas(url):
    """Split a SAS URL into its resource coordinates and signed fields."""
    if not isinstance(url, str) or len(url) > MAX_URL_LEN:
        _fail()
    # The address must use the secure protocol.
    if not url.startswith("https://"):
        _fail()
    rest = url[len("https://"):]
    if "?" not in rest:
        _fail()
    target, _, query_text = rest.partition("?")
    host, _, raw_path = target.partition("/")

    # Host is the account name plus the fixed blob endpoint suffix.
    if not host.endswith(ACCOUNT_SUFFIX):
        _fail()
    account = host[: -len(ACCOUNT_SUFFIX)]
    if ACCOUNT_RE.match(account) is None:
        _fail()

    # Split the path at the first slash into container and object name.  A
    # trailing slash stays part of the object name so that a trailing empty
    # segment is caught by the segment rules below (a slash right after the
    # container simply yields an empty object name).
    container, _, blob = raw_path.partition("/")
    if CONTAINER_RE.match(container) is None:
        _fail()
    if blob:
        if BLOB_RE.match(blob) is None:
            _fail()
        # Object names must not contain empty, "." or ".." path segments.
        if any(segment in ("", ".", "..") for segment in blob.split("/")):
            _fail()

    query = {}
    for chunk in query_text.split("&"):
        if not chunk:
            _fail()
        name, sep, value = chunk.partition("=")
        if not sep or not name or name in query:
            _fail()
        if name not in REQUIRED + OPTIONAL:
            _fail()
        query[name] = value

    for name in REQUIRED:
        if name not in query:
            _fail()

    if query["sv"] not in VERSIONS:
        _fail()
    if query["sr"] not in RESOURCES:
        _fail()

    permissions = query["sp"]
    if not isinstance(permissions, str):
        _fail()
    if not 1 <= len(permissions) <= MAX_PERMISSION_LEN:
        _fail()
    if len(set(permissions)) != len(permissions):
        _fail()
    indexes = []
    for char in permissions:
        if char not in PERMISSION_ORDER:
            _fail()
        indexes.append(PERMISSION_ORDER.index(char))
    # Unique characters drawn from the fixed sequence must appear in the
    # sequence's own order (the index list is strictly increasing).
    if indexes != sorted(indexes):
        _fail()

    expires = _parse_utc(query["se"])
    starts_text = ""
    if "st" in query:
        starts_text = query["st"]
        starts = _parse_utc(starts_text)
        # Expiry must be strictly later than the start...
        if expires <= starts:
            _fail()
        # ...and the two ends may be at most seven days apart.
        if (expires - starts).total_seconds() > MAX_WINDOW:
            _fail()

    if "spr" in query and query["spr"] not in PROTOCOLS:
        _fail()
    if "sip" in query:
        _parse_sip(query["sip"])

    # Resource type and object name must agree.
    if query["sr"] == "b" and not blob:
        _fail()
    if query["sr"] == "c" and blob:
        _fail()

    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "account": account,
        "container": container,
        "blob": blob,
        "query": query,
        # Missing start is the empty segment, never a placeholder word.
        "starts": starts_text,
        "expires": query["se"],
        "audit": [],
    }


def canonical_string(parsed):
    """Build the eight-segment Azure service SAS string to sign."""
    if parsed.get("stage") != "parse":
        return parsed
    query = parsed["query"]
    path = "/blob/%s/%s" % (parsed["account"], parsed["container"])
    if parsed["blob"]:
        path = path + "/" + parsed["blob"]
    # 权限、起始、到期、资源、地址范围、协议、版本、资源类型.
    parts = [
        query["sp"],
        parsed["starts"],
        parsed["expires"],
        path,
        query.get("sip", ""),
        query.get("spr", ""),
        query["sv"],
        query["sr"],
    ]
    return {
        "state": "canonical",
        "stage": "canonical",
        "stages": list(STAGES[:2]),
        "account": parsed["account"],
        "container": parsed["container"],
        "blob": parsed["blob"],
        "query": dict(query),
        "starts": parsed["starts"],
        "expires": parsed["expires"],
        "resource": path,
        "string_to_sign": "\n".join(parts),
        "audit": [],
    }


def _key(value):
    """Validate the signing key: standard base64 of exactly 32 bytes."""
    return _decode_b64_32(value)


def sign(canonical, key):
    """Compute the SAS signature over the canonical string."""
    if canonical.get("stage") != "canonical":
        return canonical
    raw = _key(key)
    digest = hmac.new(
        raw, canonical["string_to_sign"].encode("utf-8"), hashlib.sha256
    ).digest()
    state = dict(canonical)
    state["stage"] = "sign"
    state["stages"] = list(STAGES[:3])
    state["signature"] = base64.b64encode(digest).decode("ascii")
    return state


def verify(signed, now):
    """Compare the presented signature and enforce the validity window."""
    if signed.get("stage") != "sign":
        return signed
    presented = signed["query"].get("sig", "")
    # The embedded signature must meet the 44-char / 32-byte canonical
    # standard-encoding contract before it can be compared.
    _decode_b64_32(presented)
    if not hmac.compare_digest(signed["signature"], presented):
        return _rejected("sign", "signature_mismatch")

    if not isinstance(now, str) or ISO_RE.match(now) is None:
        _fail()
    current = _parse_utc(now)
    expires = _parse_utc(signed["expires"])
    # "Now" must not be later than expiry (equality is still inside).
    if current > expires:
        return _rejected("window", "expired")
    # When a start is present, "now" must not be earlier than it.
    starts_text = signed.get("starts", "")
    if starts_text:
        starts = _parse_utc(starts_text)
        if current < starts:
            return _rejected("window", "not_yet_valid")

    return {
        "state": "valid",
        "stage": "window",
        "stages": list(STAGES[:4]),
        "reason": "signature_verified",
        "account": signed["account"],
        "container": signed["container"],
        "blob": signed["blob"],
        "resource": signed["resource"],
        "permissions": signed["query"]["sp"],
        "version": signed["query"]["sv"],
        "starts": signed["starts"],
        "expires": signed["expires"],
        "signature": presented,
        "audit": [],
    }


def audit(valid):
    """Emit the audit record for a valid SAS."""
    if valid.get("state") != "valid":
        return valid
    state = dict(valid)
    state["stage"] = "emit"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "account": valid["account"],
            "resource": valid["resource"],
            "permissions": valid["permissions"],
            "version": valid["version"],
            "expires": valid["expires"],
            "signature": valid["signature"],
        }
    ]
    return state


def run_sas(bundle):
    """Drive parse, canonical, sign, window and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    try:
        parsed = parse_sas(bundle["url"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_url")
    try:
        canonical = canonical_string(parsed)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("canonical", "malformed_canonical")
    try:
        signed = sign(canonical, bundle["key"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("sign", "malformed_key")
    try:
        valid = verify(signed, bundle["now"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("window", "malformed_clock")
    if valid.get("state") != "valid":
        return valid
    return audit(valid)
