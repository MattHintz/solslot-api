"""Contract tests using synthetic identifiers and an in-process HTTP transport only."""
import asyncio
import base64
import json
from time import time

import httpx
import pytest
from fastapi import HTTPException, Request

if __package__:
    from .identity import ADMIN_URL, CUSTOMER_URL, VALUATION_ADMIN_URL, VAULT_COOKIE, Identity
else:
    from identity import ADMIN_URL, CUSTOMER_URL, VALUATION_ADMIN_URL, VAULT_COOKIE, Identity

GEN = "0x" + "12" * 32
VAULT = "0x" + "34" * 32
EVM = "0x" + "ab" * 20
CHIA = "0x" + "88" * 48
IDENTITY = Identity(CUSTOMER_URL, ADMIN_URL, GEN)
COOKIE = VAULT_COOKIE + "=mock.vault.example"
JSON = {"Cache-Control": "private, no-store", "Content-Type": "application/json; charset=utf-8"}


def request(*pairs):
    return Request({"type": "http", "headers": [(k.encode(), v.encode()) for k, v in pairs]})


def authorization(**changes):
    claims = dict(scope="admin", generation_id=GEN, sub=EVM, authority_slot=0,
                  auth_type="evm", exp=int(time()) + 100)
    part = base64.urlsafe_b64encode(json.dumps({**claims, **changes}).encode()).decode().rstrip("=")
    return ("authorization", f"Bearer mock.{part}.example")


def snapshot():
    return dict(schema="solslot.current-customer-session.v1", network="mainnet", generationId=GEN,
                authType="evm", owner=EVM, checkedAt=int(time()), sessionExpiresAt=int(time()) + 60,
                vault=dict(network="mainnet", generationId=GEN, vaultLauncherId=VAULT,
                           identityVerified=False))


def valid(data):
    return httpx.Response(200, json=data, headers=JSON)


def fails(operation, status):
    with pytest.raises(HTTPException) as error:
        asyncio.run(operation)
    assert error.value.status_code == status
    assert "no-store" in error.value.headers["Cache-Control"]
    assert "mock" not in error.value.detail


@pytest.fixture(autouse=True)
def upstream(monkeypatch):
    calls, responses = [], []
    original = httpx.AsyncClient

    def send(r):
        assert r.method == "GET" and not r.content
        assert "x-forwarded-host" not in r.headers and "referer" not in r.headers
        calls.append(r)
        result = responses.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    def client(**kwargs):
        assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False
        return original(transport=httpx.MockTransport(send), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    yield calls, responses
    assert not responses


@pytest.mark.parametrize("customer,admin,generation", [
    (CUSTOMER_URL + "/", ADMIN_URL, GEN),
    (CUSTOMER_URL.replace("https:", "http:"), ADMIN_URL, GEN),
    (CUSTOMER_URL, ADMIN_URL.replace("solslot.com", "solslot.com.example"), GEN),
    (CUSTOMER_URL, ADMIN_URL + "?return=elsewhere", GEN),
    (CUSTOMER_URL, ADMIN_URL, "0x" + "0" * 64),
    (CUSTOMER_URL, ADMIN_URL, ""),
])
def test_configuration_is_pinned(customer, admin, generation):
    with pytest.raises(ValueError):
        Identity(customer, admin, generation)


def test_only_expected_credentials_reach_each_origin(upstream):
    calls, responses = upstream
    auth = authorization()
    both = request(("cookie", "unrelated=x; " + COOKIE), auth, ("x-forwarded-host", "example.invalid"))
    responses.extend([valid(snapshot()), valid(dict(active=True, owner=EVM, authority_slot=0))])
    assert asyncio.run(IDENTITY.vault(both)) == VAULT
    assert asyncio.run(IDENTITY.admin(both)) == EVM
    buyer, desk = calls
    assert str(buyer.url) == CUSTOMER_URL and str(desk.url) == ADMIN_URL
    assert buyer.headers["cookie"] == COOKIE and "authorization" not in buyer.headers
    assert desk.headers["authorization"] == auth[1] and "cookie" not in desk.headers


def test_native_genesis_vault_and_valuation_desk(upstream):
    calls, responses = upstream
    native = "chia_bls:" + CHIA
    adapter = Identity(CUSTOMER_URL, VALUATION_ADMIN_URL, GEN)
    responses.extend([valid(dict(snapshot(), authType="chia_bls", owner=CHIA, origin="GENESIS")),
                      valid(dict(active=True, owner=native, authority_slot=2))])
    assert asyncio.run(adapter.vault(request(("cookie", COOKIE)))) == VAULT
    auth = authorization(sub=native, auth_type="chia_bls", authority_slot=2)
    assert asyncio.run(adapter.admin(request(auth))) == native
    assert str(calls[1].url) == VALUATION_ADMIN_URL


def test_missing_ambiguous_or_malformed_credentials_make_no_requests(upstream):
    cookie, auth = ("cookie", COOKIE), authorization()
    for r in [request(), request(auth), request(cookie, cookie),
              request(("cookie", COOKIE + "; " + COOKIE)), request(("cookie", COOKIE + ",bad"))]:
        assert asyncio.run(IDENTITY.vault(r)) is None
    for r in [request(), request(cookie), request(auth, auth), request(("authorization", "Basic bad"))]:
        fails(IDENTITY.admin(r), 401)
    assert not upstream[0]


@pytest.mark.parametrize("status", [401, 403])
def test_recheck_expired_or_revoked_sessions(upstream, status):
    calls, responses = upstream
    responses.extend([valid(snapshot()), httpx.Response(status), httpx.Response(status),
                      valid(dict(snapshot(), sessionExpiresAt=1))])
    r = request(("cookie", COOKIE))
    assert asyncio.run(IDENTITY.vault(r)) == VAULT
    assert asyncio.run(IDENTITY.vault(r)) is None
    fails(IDENTITY.admin(request(authorization())), status)
    assert asyncio.run(IDENTITY.vault(r)) is None
    assert len(calls) == 4


@pytest.mark.parametrize("invalid", [
    {"schema": "other"}, {"network": "testnet11"}, {"generationId": VAULT},
    {"owner": ""}, {"authType": "chia_bls"}, {"checkedAt": 1}, {"sessionExpiresAt": True},
    {"vault": None}, {"vault.generationId": VAULT}, {"vault.network": "testnet11"},
    {"vault.vaultLauncherId": EVM}, {"vault.vaultLauncherId": "0x" + "0" * 64},
])
def test_rejects_unusable_session_data(upstream, invalid):
    data = snapshot()
    for key, value in invalid.items():
        target = data["vault"] if key.startswith("vault.") else data
        target[key.split(".")[-1]] = value
    upstream[1].append(valid(data))
    fails(IDENTITY.vault(request(("cookie", COOKIE))), 503)


@pytest.mark.parametrize("change", [
    {"scope": "vault"}, {"generation_id": VAULT}, {"sub": CHIA}, {"exp": 0},
    {"authority_slot": False}, {"authority_slot": 1}, {"auth_type": "other"},
])
def test_requires_introspected_token_bound_to_same_deployment_and_owner(upstream, change):
    upstream[1].append(valid(dict(active=True, owner=EVM, authority_slot=0)))
    fails(IDENTITY.admin(request(authorization(**change))), 403)


@pytest.mark.parametrize("change", [{"active": 1}, {"authority_slot": False},
                                    {"authority_slot": 3}, {"owner": None}])
def test_admin_requires_well_formed_positive_introspection(upstream, change):
    upstream[1].append(valid({**dict(active=True, owner=EVM, authority_slot=0), **change}))
    fails(IDENTITY.admin(request(authorization())), 503)


@pytest.mark.parametrize("result", [
    httpx.Response(307, headers={"Location": "https://example.invalid/"}),
    httpx.Response(404), httpx.Response(503), httpx.ReadTimeout("mock"),
    httpx.Response(200, text="mock"), httpx.Response(200, json=snapshot()),
    httpx.Response(200, headers=JSON, content=b"{" + b"a" * 32768),
    httpx.Response(200, headers=JSON, content=b'{"a":true,"a":false}'),
])
def test_unavailable_is_not_signed_out_and_redirects_are_never_followed(upstream, result):
    upstream[1].append(result)
    fails(IDENTITY.vault(request(("cookie", COOKIE))), 503)
    assert len(upstream[0]) == 1


def test_loopback_uses_only_pinned_gets_with_explicit_host(upstream):
    calls, responses = upstream
    adapter = Identity.same_machine(GEN)
    auth = authorization()
    both = request(auth, ("cookie", COOKIE + "; unrelated=private"), ("host", "other.invalid"))
    responses.extend([valid(snapshot()), valid(dict(active=True, owner=EVM, authority_slot=0))])
    assert asyncio.run(adapter.vault(both)) == VAULT
    assert asyncio.run(adapter.admin(both)) == EVM
    buyer, desk = calls
    assert str(buyer.url) == "http://127.0.0.1:18977/customer/registration/session"
    assert str(desk.url) == "http://127.0.0.1:18967/admin/auth/session"
    assert buyer.headers["host"] == desk.headers["host"] == "solslot.com"
    assert buyer.headers["cookie"] == COOKIE and "authorization" not in buyer.headers
    assert desk.headers["authorization"] == auth[1] and "cookie" not in desk.headers


def test_loopback_rejects_reconfiguration_and_untrusted_responses(upstream):
    calls, responses = upstream
    adapter = Identity.same_machine(GEN)
    for buyer, desk, mode in [
        (adapter.customer_url, adapter.admin_url, False), (CUSTOMER_URL, adapter.admin_url, True),
        (adapter.customer_url, ADMIN_URL, True), (adapter.customer_url + "/", adapter.admin_url, True),
        (adapter.customer_url, adapter.admin_url.replace("127.0.0.1", "localhost"), True),
    ]:
        with pytest.raises(ValueError):
            Identity(buyer, desk, GEN, loopback=mode)
    responses.extend([httpx.Response(302, headers={"location": ADMIN_URL}),
                      httpx.Response(200, json=snapshot()), httpx.Response(403), httpx.Response(401)])
    fails(adapter.admin(request(authorization())), 503)
    fails(adapter.vault(request(("cookie", COOKIE))), 503)
    fails(adapter.admin(request(authorization())), 403)
    assert asyncio.run(adapter.vault(request(("cookie", COOKIE)))) is None
    assert len(calls) == 4
