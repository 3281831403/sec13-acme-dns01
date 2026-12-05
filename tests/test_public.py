"""Public smoke tests for the ACME dns-01 challenge exchange."""

from __future__ import annotations

import base64
import hashlib

import pytest

from acmedns import (
    STAGES,
    authorize,
    key_authorization,
    normalize_identifier,
    parse_order,
    profile,
    publish,
    run_issuance,
    txt_value,
    validate,
)

NOW = 1_700_000_000
END = NOW + 600
NAME = "app.example.com"
TOKEN = "tok-" + "a" * 20
THUMB = hashlib.sha256(b"account-key-1").hexdigest()


def order(identifier=NAME, not_before=NOW - 60, not_after=END, thumbprint=THUMB):
    return {
        "identifier": identifier,
        "not_before": not_before,
        "not_after": not_after,
        "thumbprint": thumbprint,
    }


def challenge(token=TOKEN, not_before=NOW - 30, not_after=END - 60, kind="dns-01"):
    return {"type": kind, "token": token, "not_before": not_before, "not_after": not_after}


def record(name=None, value=None, ttl=120):
    return {
        "name": "_acme-challenge." + NAME if name is None else name,
        "value": expected_value() if value is None else value,
        "ttl": ttl,
    }


def expected_value(token=TOKEN, thumbprint=THUMB):
    material = (token + "." + thumbprint).encode("ascii")
    return base64.urlsafe_b64encode(hashlib.sha256(material).digest()).decode("ascii").rstrip("=")


def published():
    return publish(authorize(parse_order(order()), challenge()))


def test_identifier_folding_and_profile():
    assert profile()["stages"] == list(STAGES)
    assert profile()["min_token"] == 16 and profile()["max_records"] == 8
    folded = normalize_identifier("*.App.Example.COM")
    assert folded == {"name": "app.example.com", "wildcard": True}
    assert normalize_identifier("Shard-7.example.com") == {
        "name": "shard-7.example.com",
        "wildcard": False,
    }
    for bad in (
        "-edge.example.com",
        "edge-.example.com",
        "single-label",
        "a" * 64 + ".example.com",
        "under_score.example.com",
        "app.example.com.",
        "app..example.com",
    ):
        with pytest.raises(ValueError):
            normalize_identifier(bad)
    with pytest.raises(ValueError):
        profile("loose")


def test_key_authorization_and_txt_value():
    auth = key_authorization(TOKEN, THUMB)
    assert auth == TOKEN + "." + THUMB
    value = txt_value(TOKEN, THUMB)
    assert value == expected_value()
    assert "=" not in value and len(value) == 43
    assert txt_value(TOKEN, THUMB) == value
    token_only = base64.urlsafe_b64encode(hashlib.sha256(TOKEN.encode("ascii")).digest()).decode("ascii")
    assert value != token_only.rstrip("=")
    for bad_token in (TOKEN[:15], TOKEN + "a" * 50, "token with space", "abc"):
        with pytest.raises(ValueError):
            key_authorization(bad_token, THUMB)
    with pytest.raises(ValueError):
        key_authorization(TOKEN, THUMB.upper())


def test_order_and_challenge_binding():
    parsed = parse_order(order(identifier="*.App.Example.COM"))
    assert parsed["state"] == "order" and parsed["stages"] == ["order"]
    assert parsed["name"] == "app.example.com" and parsed["wildcard"] is True
    with pytest.raises(ValueError):
        parse_order(dict(order(), extra=1))
    with pytest.raises(ValueError):
        parse_order(order(not_after=NOW - 60))
    with pytest.raises(ValueError):
        parse_order(order(thumbprint=THUMB.upper()))
    bound = authorize(parsed, challenge())
    assert bound["state"] == "authorized" and bound["stages"] == list(STAGES[:2])
    assert bound["token"] == TOKEN
    with pytest.raises(ValueError):
        authorize(parsed, challenge(kind="http-01"))
    with pytest.raises(ValueError):
        authorize(parsed, challenge(not_after=END + 60))
    with pytest.raises(ValueError):
        authorize(parsed, challenge(not_before=NOW - 120))
    with pytest.raises(ValueError):
        authorize(parsed, challenge(token="short"))
    shown = publish(bound)
    assert shown["dns_name"] == "_acme-challenge.app.example.com"
    assert shown["stages"] == list(STAGES[:3])


def test_record_lookup_rules():
    state = published()
    good = [record()]
    assert state["expected"] == expected_value()
    checked = validate(state, good, NOW)
    assert checked["state"] == "validated" and checked["stages"] == list(STAGES[:4])
    assert checked["consumed"] is True
    with pytest.raises(ValueError):
        validate(state, [record(value=state["expected"].upper())], NOW)
    with pytest.raises(ValueError):
        validate(state, [record(value=state["expected"].lower())], NOW)
    with pytest.raises(ValueError):
        validate(state, [record(name="_acme-challenge.other.example.com")], NOW)
    with pytest.raises(ValueError):
        validate(state, [record(ttl=10)], NOW)
    with pytest.raises(ValueError):
        validate(state, [record(ttl=4000)], NOW)
    with pytest.raises(ValueError):
        validate(state, [], NOW)
    spaced = [record(), record()]
    with pytest.raises(ValueError):
        validate(state, spaced, NOW, policy="relaxed")
    mixed = [record(), record(name="unrelated.example.com", value="x")]
    assert validate(state, mixed, NOW, policy="relaxed")["state"] == "validated"
    with pytest.raises(ValueError):
        validate(state, mixed, NOW)


def test_full_issuance_boundaries_and_replay():
    consumed = set()
    out = run_issuance(order(), challenge(), [record()], now=NOW, consumed=consumed)
    assert out["state"] == "issued" and out["stages"] == list(STAGES)
    assert out["name"] == NAME and out["wildcard"] is False
    assert out["dns_name"] == "_acme-challenge." + NAME
    assert consumed == {TOKEN}

    edge = run_issuance(
        order(not_after=END), challenge(not_after=END), [record()], now=END
    )
    assert edge["state"] == "issued"

    late = run_issuance(order(), challenge(), [record()], now=END + 1)
    assert late["stage"] == "validation" and late["stages"] == list(STAGES[:4])
    assert late["dns_name"] == "" and late["expected"] == ""

    early = run_issuance(order(), challenge(), [record()], now=NOW - 61)
    assert early["stage"] == "validation"

    used = run_issuance(order(), challenge(), [record()], now=NOW, consumed={TOKEN})
    assert used["stage"] == "validation" and used["state"] == "rejected"

    broken = run_issuance(order(identifier="../escape"), challenge(), [record()], now=NOW)
    assert broken["stage"] == "order" and broken["stages"] == ["order"]

    wrong_type = run_issuance(order(), challenge(kind="http-01"), [record()], now=NOW)
    assert wrong_type["stage"] == "authorization"

    with pytest.raises(ValueError):
        run_issuance(order(), challenge(), [record()], policy="loose", now=NOW)
