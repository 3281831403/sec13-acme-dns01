"""ACME dns-01 authorization: identifier folding, TXT response and issuance."""

from __future__ import annotations

import base64
import hashlib

ERROR = "invalid acme dns01 exchange"
STAGES = ("order", "authorization", "challenge", "validation", "issuance")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
TOKENS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
DIGITS = frozenset("0123456789abcdef")
MAX_NAME = 253
MAX_LABEL = 63
MIN_TOKEN = 16
MAX_TOKEN = 64
MAX_RECORDS = 8
MIN_TTL = 30
MAX_TTL = 3600
CHALLENGE = "_acme-challenge"


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high=None):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if value < low or (high is not None and value > high):
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in DIGITS for char in value):
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary and the challenge budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "min_token": MIN_TOKEN,
        "max_records": MAX_RECORDS,
        "min_ttl": MIN_TTL,
        "max_ttl": MAX_TTL,
        "max_label": MAX_LABEL,
    }


def normalize_identifier(value):
    """Fold one requested identifier into a lowercase name and a wildcard flag."""
    text = _text(value, MAX_NAME + 2)
    wildcard = False
    name = text.lower()
    if name.startswith("*"):
        wildcard = True
        name = name[1:]
        if name.startswith("."):
            name = name[1:]
    if not name or len(name) > MAX_NAME or "." not in name or name.endswith("."):
        raise ValueError(ERROR)
    for label in name.split("."):
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
    return {"name": name, "wildcard": wildcard}


def key_authorization(token, thumbprint):
    """Join one challenge token with the account key thumbprint."""
    token = _text(token, MAX_TOKEN, MIN_TOKEN)
    if any(char not in TOKENS for char in token):
        raise ValueError(ERROR)
    thumbprint = _hex(thumbprint, 64)
    return token + "." + thumbprint


def txt_value(token, thumbprint):
    """Derive the TXT record value of a dns-01 challenge."""
    material = key_authorization(token, thumbprint).encode("ascii")
    digest = hashlib.sha256(material).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def parse_order(document):
    """Validate one order document and freeze its window."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"identifier", "not_before", "not_after", "thumbprint"}:
        raise ValueError(ERROR)
    target = normalize_identifier(document["identifier"])
    not_before = _count(document["not_before"], 1)
    not_after = _count(document["not_after"], 1)
    if not_after <= not_before:
        raise ValueError(ERROR)
    thumbprint = _hex(document["thumbprint"], 64)
    return {
        "state": "order",
        "stage": "order",
        "stages": list(STAGES[:1]),
        "name": target["name"],
        "wildcard": target["wildcard"],
        "not_before": not_before,
        "not_after": not_after,
        "thumbprint": thumbprint,
        "token": "",
        "dns_name": "",
        "expected": "",
        "consumed": False,
    }


def authorize(state, challenge):
    """Bind a dns-01 challenge to the order and check its window."""
    if state.get("state") != "order":
        return state
    if not isinstance(challenge, dict) or set(challenge) != {
        "type",
        "token",
        "not_before",
        "not_after",
    }:
        raise ValueError(ERROR)
    if challenge["type"] != "dns-01":
        raise ValueError(ERROR)
    token = key_authorization(challenge["token"], state["thumbprint"]).split(".")[0]
    not_before = _count(challenge["not_before"], 1)
    not_after = _count(challenge["not_after"], 1)
    if not_after <= not_before:
        raise ValueError(ERROR)
    if not_before < state["not_before"] or not_after > state["not_after"]:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "authorized"
    out["stage"] = "authorization"
    out["stages"] = list(STAGES[:2])
    out["token"] = token
    return out


def publish(state):
    """Derive the challenge record name and the expected value."""
    if state.get("state") != "authorized":
        return state
    out = dict(state)
    out["state"] = "published"
    out["stage"] = "challenge"
    out["stages"] = list(STAGES[:3])
    out["dns_name"] = CHALLENGE + "." + state["name"]
    out["expected"] = txt_value(state["token"], state["thumbprint"])
    return out


def validate(state, records, now=0, consumed=None, policy=DEFAULT_POLICY):
    """Check the published TXT records against the expected response."""
    if state.get("state") != "published":
        return state
    if policy not in POLICIES:
        raise ValueError(ERROR)
    now = _count(now, 0)
    if not state["not_before"] <= now <= state["not_after"]:
        raise ValueError(ERROR)
    if consumed is not None:
        if not isinstance(consumed, set):
            raise ValueError(ERROR)
        if state["token"] in consumed:
            raise ValueError(ERROR)
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError(ERROR)
    if policy == "strict" and len(records) != 1:
        raise ValueError(ERROR)
    matches = 0
    for record in records:
        if not isinstance(record, dict) or set(record) != {"name", "value", "ttl"}:
            raise ValueError(ERROR)
        if not isinstance(record["name"], str) or not isinstance(record["value"], str):
            raise ValueError(ERROR)
        name = record["name"].lower()
        if name.endswith("."):
            name = name[:-1]
        value = record["value"]
        _count(record["ttl"], MIN_TTL, MAX_TTL)
        if name != state["dns_name"]:
            continue
        if value != state["expected"]:
            continue
        matches += 1
    if matches != 1:
        raise ValueError(ERROR)
    if consumed is not None:
        consumed.add(state["token"])
    out = dict(state)
    out["state"] = "validated"
    out["stage"] = "validation"
    out["stages"] = list(STAGES[:4])
    out["consumed"] = True
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "name": "",
        "wildcard": False,
        "dns_name": "",
        "expected": "",
        "token": "",
        "consumed": False,
    }


def run_issuance(order, challenge, records, policy=DEFAULT_POLICY, now=0, consumed=None):
    """Walk order, authorization, challenge, validation and issuance."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_order(order)
    except ValueError:
        return _reject("order", "malformed_order")
    try:
        bound = authorize(parsed, challenge)
    except ValueError:
        return _reject("authorization", "challenge_binding")
    try:
        published = publish(bound)
    except ValueError:
        return _reject("challenge", "challenge_publication")
    try:
        checked = validate(published, records, now, consumed, policy)
    except ValueError:
        return _reject("validation", "response_mismatch")
    return {
        "state": "issued",
        "stage": "issuance",
        "reason": "",
        "stages": list(STAGES),
        "name": checked["name"],
        "wildcard": checked["wildcard"],
        "dns_name": checked["dns_name"],
        "expected": checked["expected"],
        "token": checked["token"],
        "consumed": True,
        "policy": policy,
    }
