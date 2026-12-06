"""Public acceptance tests for the Azure Blob service SAS exercise."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest

from azuresas import (
    STAGES,
    audit,
    canonical_string,
    parse_sas,
    profile,
    run_sas,
    sign,
    verify,
)

KEY = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
ACCOUNT = "acct2026"
NOW = "2026-11-19T11:00:00Z"


def sas(container="photos", blob="cat.jpg", sp="rl", sv="2022-11-02", sr="b",
        st="2026-11-19T10:00:00Z", se="2026-11-19T12:00:00Z", spr="https", sip=None, key=KEY):
    path = "/blob/%s/%s" % (ACCOUNT, container)
    if blob:
        path = path + "/" + blob
    string_to_sign = "\n".join([sp, st or "", se, path, sip or "", spr or "", sv, sr])
    digest = hmac.new(base64.b64decode(key), string_to_sign.encode(), hashlib.sha256).digest()
    signature = base64.b64encode(digest).decode("ascii")
    query = "sv=%s&sr=%s&sp=%s&se=%s&sig=%s" % (sv, sr, sp, se, signature)
    if st:
        query += "&st=" + st
    if spr:
        query += "&spr=" + spr
    if sip:
        query += "&sip=" + sip
    url = "https://%s.blob.core.windows.net/%s" % (ACCOUNT, container)
    if blob:
        url += "/" + blob
    return url + "?" + query


def bundle(url=None, key=KEY, now=NOW):
    return {"url": sas() if url is None else url, "key": key, "now": now}


def test_profile_and_url_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["versions"][-1] == "2022-11-02"
    assert front["permissions"] == "racwdxltmeop"
    assert front["max_window"] == 604800

    parsed = parse_sas(sas())
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert parsed["account"] == ACCOUNT and parsed["container"] == "photos"
    assert parsed["blob"] == "cat.jpg" and parsed["query"]["sp"] == "rl"

    with pytest.raises(ValueError):
        parse_sas(sas().replace(ACCOUNT, "Acct2026", 1))
    with pytest.raises(ValueError):
        parse_sas(sas().replace("https://", "http://", 1))


def test_permission_order_and_charset():
    assert parse_sas(sas(sp="rl"))["query"]["sp"] == "rl"
    assert parse_sas(sas(sp="racwdxlt"))["query"]["sp"] == "racwdxlt"
    with pytest.raises(ValueError):
        parse_sas(sas(sp="lr"))
    with pytest.raises(ValueError):
        parse_sas(sas(sp="rr"))
    with pytest.raises(ValueError):
        parse_sas(sas(sp="rz"))
    with pytest.raises(ValueError):
        parse_sas(sas(sp=""))


def test_canonical_string_order():
    canonical = canonical_string(parse_sas(sas()))
    assert canonical["stage"] == "canonical" and canonical["stages"] == list(STAGES[:2])
    assert canonical["resource"] == "/blob/%s/photos/cat.jpg" % ACCOUNT
    assert canonical["string_to_sign"] == (
        "rl\n2026-11-19T10:00:00Z\n2026-11-19T12:00:00Z\n"
        "/blob/acct2026/photos/cat.jpg\n\nhttps\n2022-11-02\nb"
    )

    without_start = canonical_string(parse_sas(sas(st="", se="2026-11-19T12:00:00Z")))
    assert without_start["string_to_sign"].startswith("rl\n\n2026-11-19T12:00:00Z\n")

    container = canonical_string(parse_sas(sas(sr="c", blob="")))
    assert container["resource"] == "/blob/%s/photos" % ACCOUNT
    assert container["string_to_sign"].endswith("\n2022-11-02\nc")


def test_valid_sas_is_accepted():
    out = run_sas(bundle())
    assert out["state"] == "valid" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["audit"][0]["account"] == ACCOUNT
    assert out["audit"][0]["resource"] == "/blob/%s/photos/cat.jpg" % ACCOUNT
    assert out["audit"][0]["permissions"] == "rl"
    assert len(out["audit"][0]["signature"]) == 44

    canonical = canonical_string(parse_sas(sas()))
    signed = sign(canonical, KEY)
    assert signed["stage"] == "sign" and signed["stages"] == list(STAGES[:3])
    assert out["audit"][0]["signature"] == signed["signature"]
    assert verify(signed, NOW)["stage"] == "window"


def test_window_and_key_contracts():
    assert run_sas(bundle(now="2026-11-19T12:00:01Z"))["reason"] == "expired"
    assert run_sas(bundle(now="2026-11-19T12:00:01Z"))["stage"] == "window"
    assert run_sas(bundle(now="2026-11-19T09:59:59Z"))["reason"] == "not_yet_valid"
    assert run_sas(bundle(now="2026-11-19T12:00:00Z"))["state"] == "valid"

    with pytest.raises(ValueError):
        parse_sas(sas(se="2026-11-19T09:00:00Z"))
    with pytest.raises(ValueError):
        parse_sas(sas(se="2026-11-30T12:00:00Z"))

    short_key = base64.b64encode(b"0123456789abcdef").decode("ascii")
    with pytest.raises(ValueError):
        sign(canonical_string(parse_sas(sas())), short_key)

    fabricated = audit(
        {
            "state": "valid",
            "stage": "window",
            "stages": list(STAGES[:4]),
            "account": ACCOUNT,
            "container": "photos",
            "blob": "cat.jpg",
            "resource": "/blob/%s/photos/cat.jpg" % ACCOUNT,
            "permissions": "rl",
            "version": "2022-11-02",
            "starts": "2026-11-19T10:00:00Z",
            "expires": "2026-11-19T12:00:00Z",
            "signature": "A" * 44,
            "audit": [],
        }
    )
    assert fabricated["stage"] == "emit" and fabricated["audit"][0]["version"] == "2022-11-02"