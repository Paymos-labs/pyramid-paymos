"""Pin and verify 100% of canonical Paymos SDK conformance vectors from tests/fixtures/contract.json."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pyramid_paymos import (
    API_BASE_URL,
    USER_AGENT,
    build_string_to_sign,
    canonicalize_query,
    http_error_category,
    parse_problem_details,
    parse_webhook_event,
    sha256_body_hash,
    sign_request,
    validate_checkout_url,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

CONTRACT_PATH = Path(__file__).resolve().parent / "fixtures" / "contract.json"
EXPECTED_CONTRACT_SHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"


@pytest.fixture(scope="module")
def contract() -> dict[str, Any]:
    return json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))


def _dig(obj: dict[str, Any], path: list[str]) -> Any:
    cur: Any = obj
    for key in path:
        assert isinstance(cur, dict)
        assert key in cur
        cur = cur[key]
    return cur


def test_contract_fixture_sha256_exact() -> None:
    digest = hashlib.sha256(CONTRACT_PATH.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert digest == EXPECTED_CONTRACT_SHA256


def test_contract_base_url_and_user_agent(contract: dict[str, Any]) -> None:
    assert API_BASE_URL == contract["base_url"] == "https://api.paymos.io"
    assert USER_AGENT.startswith(contract["user_agent_prefix"])


def test_post_signing_vector(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["post_signing"]
    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.body_hash == vec["body_sha256"]
    assert signed.signature == vec["signature"] == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == vec["authorization"]
    assert signed.headers["Authorization"] == vec["authorization"]
    assert signed.headers["X-Request-Timestamp"] == vec["timestamp"]
    assert signed.string_to_sign == build_string_to_sign(
        vec["timestamp"], vec["method"], vec["path"], vec["query"], vec["body"]
    )


def test_post_empty_body_signing_vector(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["post_empty_body_signing"]
    assert sha256_body_hash("") == ""
    assert sha256_body_hash(b"") == ""
    assert sha256_body_hash(None) == ""

    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == vec["signature"] == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == vec["authorization"]
    assert signed.string_to_sign.endswith("\n")


def test_get_query_signing_vector(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["get_query_signing"]
    assert canonicalize_query(
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        }
    ) == vec["query"]

    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == vec["signature"] == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="


def test_primary_webhook_vector(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["webhook"]
    assert vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    assert verify_webhook_signature(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )

    detail = verify_webhook_signature_detailed(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert detail.valid is True
    assert detail.matched_index == 1
    assert detail.matched_secret_index == 0
    assert detail.signature_count == 2
    assert detail.timestamp == vec["timestamp"]

    event = parse_webhook_event(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
        require_known_event_type=True,
    )
    assert event.event_id == "evt_123"
    assert event.event_type == "invoice.paid"
    assert event.version == 1
    assert event.data["invoice_id"] == "inv_123"


def test_all_16_ton_webhook_vectors(contract: dict[str, Any]) -> None:
    ton = contract["vectors"]["ton_webhooks"]
    vectors = ton["vectors"]
    assert len(vectors) == 16

    for vec in vectors:
        event = parse_webhook_event(
            vec["raw_body"],
            vec["header"],
            ton["secret"],
            now_seconds=ton["now"],
            tolerance_seconds=300,
            require_known_event_type=True,
        )
        assert event.event_id == vec["event_id"], vec["name"]
        assert event.event_type == vec["event_type"], vec["name"]
        assert event.version == vec["version"], vec["name"]
        for assertion in vec["expect"]:
            assert _dig(event.data, assertion["path"]) == assertion["value"], (
                f"{vec['name']}: {assertion['path']}"
            )


def test_problem_details_vectors(contract: dict[str, Any]) -> None:
    pd_vecs = contract["vectors"]["problem_details"]

    flat = parse_problem_details(json.dumps(pd_vecs["flat"]), expected_status=409)
    assert flat is not None
    assert flat.type == "about:blank"
    assert flat.title == "Conflict"
    assert flat.status == 409
    assert flat.detail == "Conflict."
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    multi = parse_problem_details(json.dumps(pd_vecs["multi"]), expected_status=400)
    assert multi is not None
    assert multi.status == 400
    assert multi.code == "validation_failed"
    assert multi.field is None
    assert len(multi.errors) == 1
    (first_err,) = multi.errors
    assert first_err.code == "field_required"
    assert first_err.field == "address"
    assert first_err.message == "Required."


def test_invoice_checkout_url_and_error_category_vectors(contract: dict[str, Any]) -> None:
    invoices = contract["vectors"]["invoices"]
    for key in (
        "create_single_product",
        "create_multi_product",
        "legacy_without_products",
        "null_products",
    ):
        payment_url = invoices[key]["response"]["payment_url"]
        assert validate_checkout_url(payment_url) == payment_url

    for status_str, expected_category in contract["errors"].items():
        assert http_error_category(int(status_str)) == expected_category
