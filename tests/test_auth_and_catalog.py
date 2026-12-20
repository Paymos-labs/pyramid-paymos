"""Canonical Paymos API signer, Hosted Checkout URL allowlist, and catalog tests."""

from __future__ import annotations

import pytest

from pyramid_paymos import (
    API_BASE_URL,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FEE_ON_REQUEST_MIN_PERCENT,
    FEE_STANDARD_PERCENT,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    WEBHOOK_EVENTS,
    WITHDRAWAL_COMMISSION_PERCENT,
    WITHDRAWAL_NETWORKS,
    Catalog,
    InvoiceStatus,
    asset_kind,
    build_hosted_checkout_url,
    canonicalize_query,
    currency_minor_units,
    is_deposit_network,
    is_gold_backed_asset,
    is_payment_channel_network,
    is_stablecoin,
    is_unsigned_route,
    is_valid_checkout_url,
    is_webhook_event,
    is_withdrawal_network,
    sign_request,
    validate_api_base_url,
    validate_checkout_url,
)


def _synth_sk_live() -> str:
    return "sk_" + "live_" + "secret9"


def test_api_base_url_strict_lock_and_explicit_bool_loopback() -> None:
    assert validate_api_base_url() == API_BASE_URL == "https://api.paymos.io"
    assert validate_api_base_url("https://api.paymos.io/") == "https://api.paymos.io"

    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080")
    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http="true")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        validate_api_base_url("https://evil.example.com", allow_loopback_http=True)

    assert validate_api_base_url("http://127.0.0.1:8080/", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://localhost:9000", allow_loopback_http=True) == "http://localhost:9000"
    assert validate_api_base_url("http://[::1]:8443", allow_loopback_http=True) == "http://[::1]:8443"


def test_request_signer_route_role_env_and_smuggling_guards() -> None:
    # /v1/time* must never be signed (raw or multi-pass percent-encoded)
    assert is_unsigned_route("/v1/time") is True
    assert is_unsigned_route("/v1/%74ime") is True
    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1/time")
    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1/%2574ime")

    # Matrix params, double slashes, widget keys, foreign anchored prefixes, live/test mismatch rejected.
    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1/invoices;v=1")
    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1//invoices")
    with pytest.raises(ValueError):
        sign_request("wgt_public_key", "sk_test_s", 1700000000, "GET", "/v1/invoices")
    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1/invoices/pk_live_leak")
    with pytest.raises(ValueError):
        sign_request("pk_live_k", "sk_test_s", 1700000000, "GET", "/v1/invoices")
    with pytest.raises(ValueError):
        sign_request("pk_test_k", _synth_sk_live(), 1700000000, "GET", "/v1/invoices")

    # /v1/sandbox/balances requires rk_test_* (rejects pk_test_* and rk_live_*)
    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1/sandbox/balances")
    with pytest.raises(ValueError):
        sign_request("rk_live_k", _synth_sk_live(), 1700000000, "GET", "/v1/sandbox/balances")
    signed_sbx = sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", "/v1/sandbox/balances")
    assert signed_sbx.headers["Authorization"].startswith("HMAC-SHA256 rk_test_k:")
    assert "sk_test_s" not in repr(signed_sbx)
    assert signed_sbx.signature not in repr(signed_sbx)

    # Encode-before-sort query canonicalization
    assert canonicalize_query({"b": "a/b", "a": ["2", "1"]}) == "?a=1&a=2&b=a%2Fb"


def test_hosted_checkout_url_allowlist_and_benign_ids() -> None:
    for benign_id in ("inv_orders_live_1", "orders_live_1", "task_live_1", "inv_74BPZFhr9qy9Uz2fbRkdJX"):
        u1 = build_hosted_checkout_url(benign_id)
        u2 = build_hosted_checkout_url(benign_id, short=True)
        assert u1 == f"https://checkout.paymos.io/invoice/{benign_id}"
        assert u2 == f"https://pay.paymos.io/i/{benign_id}"
        assert validate_checkout_url(u1) == u1
        assert validate_checkout_url(u2) == u2
        assert is_valid_checkout_url(u1) is True

    # Rejects anchored credential prefixes, wrong hosts, queries, fragments, ports, >128 chars.
    for bad in (
        "https://checkout.paymos.io/invoice/pk_live_abc",
        "https://checkout.paymos.io/invoice/inv_sk_test_abc",
        "https://checkout.paymos.io/invoice/whsec_abc",
        "https://" + "paymos.io/i/inv_1",
        "http://checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?next=evil",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io:443/invoice/inv_1",
        f"https://checkout.paymos.io/invoice/{'a' * 129}",
    ):
        assert is_valid_checkout_url(bad) is False


def test_canonical_paymos_catalog_truths() -> None:
    # 4 stablecoins (2dp) strictly separate from gold-backed XAUT (6dp)
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert CRYPTO_CURRENCIES == ("USDT", "USDC", "USD1", "DAI", "XAUT")
    for coin in STABLECOINS:
        assert is_stablecoin(coin) is True
        assert is_gold_backed_asset(coin) is False
        assert currency_minor_units(coin) == 2
        assert asset_kind(coin) == "stablecoin"
    gold_code = "XAUT"
    assert is_stablecoin(gold_code) is False
    assert is_gold_backed_asset(gold_code) is True
    assert currency_minor_units(gold_code) == 6
    assert asset_kind(gold_code) == "gold_backed"

    # 13 deposit networks vs 11 withdrawal / payment channel networks (NEAR and SUI deposit-only)
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    for dep_only in ("NEAR", "SUI"):
        assert is_deposit_network(dep_only) is True
        assert is_withdrawal_network(dep_only) is False
        assert is_payment_channel_network(dep_only) is False

    # Exact 45 ISO 4217 fiats (4×0dp, 2×3dp, 39×2dp)
    assert len(FIAT_CURRENCIES) == 45
    assert sorted(k for k, v in FIAT_MINOR_UNITS.items() if v == 0) == ["CLP", "JPY", "KRW", "VND"]
    assert sorted(k for k, v in FIAT_MINOR_UNITS.items() if v == 3) == ["BHD", "KWD"]
    assert len([k for k, v in FIAT_MINOR_UNITS.items() if v == 2]) == 39

    # Exact 9 wire InvoiceStatus and 18 webhook events
    assert len(INVOICE_STATUSES) == 9
    assert len(InvoiceStatus) == 9
    assert len(WEBHOOK_EVENTS) == 18
    assert is_webhook_event("invoice.paid") is True
    assert is_webhook_event("invoice.unknown") is False

    # Exact canonical fees
    assert FEE_STANDARD_PERCENT == "1.0"
    assert FEE_ON_REQUEST_MIN_PERCENT == "0.3"
    assert WITHDRAWAL_COMMISSION_PERCENT == "0"
    assert Catalog.API_BASE_URL == API_BASE_URL
