"""Read public deployment state and exercise the local worker without sign-in or submission.
An open result is not release authority. No user cookies, API keys or payment endpoints.
"""

import argparse
import asyncio
import json
import time
from datetime import UTC, datetime

import httpx
from solslot_puzzles.generation_vault import vault_module

from solslot_api.cloud_sols import market, oauth
from solslot_api.cloud_sols.app import Runtime, create
from solslot_api.cloud_sols.network import Mainnet
from solslot_api.generation_customer_routes import ReviewRequest

POOL = "0xe1381a667d62b22cc3f94e64e3efcedf060cd983cca37e4b9207ef1badeb7b95"
EXPECTED = "0xae8e05a93d270ac44429a1d7e44cfc3c4e5c5a036c9ea33d1766ae81fbfe1a55"


async def main(require_market=False):
    report = {
        "checkedUTC": datetime.now(UTC).isoformat(),
        "origin": oauth.ORIGIN,
        "generation": oauth.GENERATION,
        "hostedApproval": False,
        "submitted": False,
    }
    assert (
        oauth.ORIGIN == "https://solslot.com"
        and oauth.PROVIDER == "https://api.vault.chia.net"
    )
    async with httpx.AsyncClient(
        base_url=oauth.ORIGIN,
        trust_env=False,
        follow_redirects=False,
        timeout=10,
        headers={"Cache-Control": "no-cache"},
    ) as public:
        for name in ("session", "availability", "callback"):
            r = await public.get(oauth.PREFIX + "/" + name)
            report[name + "HTTP"] = r.status_code
            if name == "availability" and r.status_code == 200:
                report["cloudOpen"] = r.json().get("open") is True
        r = await public.get("/protocol-api/mainnet/customer/registration/profile")
        r.raise_for_status()
        data = r.json()
        profile = data["bindings"]
        assert data["generationId"] == profile["generationId"] == oauth.GENERATION
        assert data["network"] == profile["network"] == "mainnet"
        assert profile["poolLauncherId"] == POOL
        module = "0x" + vault_module("mainnet").get_tree_hash().hex()
        assert profile["vaultModuleHash"] == module == EXPECTED
        report["nativeRegistration"] = data["registrationEnabled"] is True
        report["poolLauncherId"] = POOL
        report["vaultModuleHash"] = module
        report["apiOwnerTypes"] = ReviewRequest.model_json_schema()["properties"][
            "authType"
        ]["enum"]
        report["nativeCloudOwner"] = "chia_cloud" in report["apiOwnerTypes"]
        a = await public.get("/checkout/mainnet/availability.json")
        a.raise_for_status()
        info = a.json()
        assert info["network"] == "mainnet"
        report["chiaCheckout"] = {
            k: info["rails"]["chia"].get(k) for k in ("state", "reason")
        }
        report["checkoutCheckedUTC"] = info["checkedAt"]
    snapshot = await market.published()
    assert (
        snapshot["network"] == "mainnet"
        and snapshot["generationId"] == oauth.GENERATION
    )
    report["paymentProfile"] = snapshot.get("paymentProfile", "joint-v1")
    report["ordersEnabled"] = snapshot["enabled"] is True
    report["solsAssetAdvertised"] = bool(snapshot.get("solsAssetId"))
    report["catalog"] = bool(snapshot.get("catalog"))
    report["identityRequiredForSols"] = snapshot.get("identityRequiredForSols")
    try:
        quotes = market.published_quotes(snapshot, int(time.time()))
        report["liveQuotes"] = len(quotes)
    except (KeyError, TypeError, ValueError):
        report["liveQuotes"] = 0

    async def source():
        return snapshot

    runtime = Runtime(Mainnet(), source)
    # Exercise local HTTP routes against the real public snapshot. A closed book
    # must reject a start before it can issue a redirect, ticket or signing request.
    app = create(runtime, lambda _request: True)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=oauth.ORIGIN,
        headers={"Origin": oauth.ORIGIN},
    ) as local:
        report["candidateAvailable"] = (
            await local.get(oauth.PREFIX + "/availability")
        ).json()["open"]
        if not report["liveQuotes"]:
            assert report["candidateAvailable"] is False
            res = await local.post(oauth.PREFIX + "/start?intent=sols", json={})
            assert (
                res.status_code == 503
                and "set-cookie" not in res.headers
                and "authorize" not in res.json()
            )
            report["localClosedBeforeConsent"] = True
    report["marketReadyForRehearsal"] = all(
        (
            report["ordersEnabled"],
            report["liveQuotes"]
            == (
                1
                if report["paymentProfile"] == market.BASE_PROFILE
                else len(market.TOKENS)
            ),
            report["solsAssetAdvertised"],
            report["candidateAvailable"],
            report["identityRequiredForSols"] is False,
        )
    )
    print(json.dumps(report, indent=2))
    if require_market and not report["marketReadyForRehearsal"]:
        raise SystemExit(2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--require-market",
        action="store_true",
        help="Exit 2 for a closed or unverified SOLS market. This grants no release authority.",
    )
    asyncio.run(main(parser.parse_args().require_market))
