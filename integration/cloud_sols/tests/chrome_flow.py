"""Run only in a network namespace with loopback as the sole interface.

Use the real website build, HTTP cookies and order middleware. Both Chia and
the published order book are fixtures. No real wallet, ledger or credentials.
"""

import asyncio
import html
import json
import os
import socket
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlencode

import pytest
import uvicorn
from starlette.responses import FileResponse, HTMLResponse, Response

from solslot_api.cloud_sols import login, oauth
from solslot_api.mainnet_sols_browser import SolsBrowser

pytest_plugins = ["test_flow"]


@pytest.mark.parametrize(
    "asset, login_case",
    [
        (11, ""),
        (10, ""),
        (9, ""),
        (8, ""),
        (7, ""),
        (7, "funding"),
        (6, ""),
        (5, ""),
        (4, ""),
        (0, ""),
        (0, "unindexed"),
        (1, ""),
        (2, ""),
        (3, ""),
        (3, "unindexed"),
    ],
)
async def test_browser(h, asset, login_case, tmp_path, monkeypatch):
    if {n for _, n in socket.if_nameindex()} != {"lo"}:
        pytest.fail(
            "Chrome fixture requires a network namespace containing only loopback"
        )
    web = Path(os.environ["SOLS_WEB_BUILD"]).resolve(strict=True)
    index = web / "_solslot/csr-shell.html"
    if not index.is_file():
        index = web / "index.csr.html"
    assert index.is_file()
    orders = SolsBrowser(h.orders)
    seen = []
    submissions = 0
    receipts = 0
    rejections = 0
    h.fault = "waiting"
    if asset == 0 and login_case == "unindexed":
        from test_primary import capture

        reads, writes = capture(h, monkeypatch, login_case)
    if asset in (10, 11):
        from test_inspection import simulate_inspection

        inspected = simulate_inspection(h, monkeypatch, asset == 11)
    if asset == 9:
        from test_offer_denial import simulate_denial

        simulate_denial(h, monkeypatch)
    if asset == 8:
        from test_offer_compare import simulate_compare

        simulate_compare(h, monkeypatch)
    if asset == 7:
        if login_case == "funding":
            from test_hosted import simulate_hosted as simulate
        else:
            from test_offer_control import simulate

        simulate(h, monkeypatch)
        if login_case == "funding":
            from solslot_api.cloud_sols import offer_control as control

            previous = oauth.graphql
            pending_once = True

            async def pending(token, doc, variables):
                nonlocal pending_once
                result = await previous(token, doc, variables)
                if doc == control.READ and pending_once:
                    pending_once = False
                    row = result["signatureRequest"]
                    row.update(status="UNSIGNED", messages=[{"signed": False}])
                    row["transaction"].update(
                        offer=None,
                        state="UNSIGNED",
                        signatureProgress={"signedCount": 0, "requiredCount": 1},
                    )
                return result

            monkeypatch.setattr(oauth, "graphql", pending)
    if asset == 6:
        from test_owner import requested_simulation

        requested_simulation(h, monkeypatch)
    if asset == 5:
        from test_owner import simulation

        simulation(h, monkeypatch)
    if asset == 4:
        from test_compatibility import install

        install(h, monkeypatch)
    if asset == 3:
        monkeypatch.setenv("SOLSLOT_CNI_LOGIN_GENERATION", oauth.GENERATION)
        h.app = login.application()
        h.fault = login_case

    async def local(scope, receive, send):
        nonlocal submissions, receipts, rejections, orders
        assert scope["type"] == "http" and scope["scheme"] == "https"
        host = dict(scope["headers"])[b"host"]
        path = scope["path"]
        method = scope["method"]
        if host == b"api.vault.chia.net" and path == "/api/auth/oauth2/authorize":
            assert method == "GET"
            h.q = parse_qs(scope["query_string"].decode("ascii"))
            assert h.q["scope"] == [
                "wallet.read offer.read"
                if asset == 11
                else "wallet.read"
                if asset == 10
                else "wallet.read transfer.create"
                if asset == 6
                else " ".join(oauth.SCOPES["login" if asset in (3, 5) else "sols"])
            ]
            assert h.q["redirect_uri"] == [oauth.CALLBACK]
            assert h.q["client_id"] == [oauth.CLIENT]
            assert h.q["code_challenge_method"] == ["S256"]
            assert not h.book.waiting() and not h.signed
            query = urlencode(
                {"iss": oauth.ISSUER, "state": h.q["state"][0], "code": "fixture"}
            )
            link = html.escape(oauth.CALLBACK + "?" + query)
            response = HTMLResponse(f'<a href="{link}">Allow fixture wallet</a>')
        elif host != b"solslot.com":
            response = Response(status_code=404)
        elif path.startswith(oauth.PREFIX + "/"):
            seen.append((method, path.rsplit("/", 1)[-1]))
            return await h.app(scope, receive, send)
        elif path.startswith("/protocol-api/mainnet/sols/batches/"):
            inner = path.removeprefix("/protocol-api/mainnet")
            if asset == 3 and inner.endswith("/status"):
                # Only an explicit read-only login is allowed while orders are closed.
                snapshot = await h.reader.source()
                snapshot.update(enabled=False, catalog=None, solsAssetId=None)
                response = Response(json.dumps(snapshot), media_type="application/json")
                return await response(scope, receive, send)
            if (
                method == "POST"
                and inner.endswith("/review")
                and asset == 1
                and not rejections
            ):
                # Simulate an independent restart of the binder. One safe retry is allowed.
                orders = SolsBrowser(h.orders)
            if method == "POST" and inner.endswith("/orders"):
                submissions += 1
                assert h.signed == 1
            if method == "GET" and "/orders/" in inner:
                assert b"x-solslot-order-receipt" in dict(scope["headers"])
                receipts += 1

            async def forward(message):
                nonlocal rejections
                if (
                    message["type"] == "http.response.start"
                    and message["status"] == 403
                ):
                    rejections += 1
                await send(message)

            return await orders(
                dict(scope, path=inner, raw_path=inner.encode()), receive, forward
            )
        elif path == "/synthetic-approval" and method == "POST":
            assert h.fault == "waiting" and h.signed == 1 and not h.book.waiting()
            h.fault = ""
            response = Response(status_code=204)
        elif path == "/beta/buy-sols":
            response = FileResponse(index)
        else:
            file = (web / path.lstrip("/")).resolve()
            response = (
                FileResponse(file)
                if file.is_relative_to(web) and file.is_file() and method == "GET"
                else Response(status_code=404)
            )
        await response(scope, receive, send)

    key, cert = str(tmp_path / "key.pem"), str(tmp_path / "cert.pem")
    await asyncio.to_thread(
        subprocess.run,
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-x509",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        stderr=subprocess.DEVNULL,
        check=True,
    )
    config = uvicorn.Config(
        local,
        host="127.0.0.1",
        port=0,
        access_log=False,
        lifespan="off",
        log_level="critical",
        ssl_certfile=cert,
        ssl_keyfile=key,
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    try:
        async with asyncio.timeout(6):
            while not server.started:
                if task.done():
                    await task
                await asyncio.sleep(0.01)
        port = server.servers[0].sockets[0].getsockname()[1]
        proc = await asyncio.create_subprocess_exec(
            "node",
            str(Path(__file__).with_name("chrome.cjs")),
            str(port),
            str(asset),
            login_case,
        )
        async with asyncio.timeout(65):
            assert await proc.wait() == 0
        if asset == 5:
            assert ("POST", "select") in seen and h.messages == 1
        if asset == 6:
            assert (
                seen.count(("POST", "select")) == 2
                and h.requests == 1
                and h.messages == 1
            )
        if asset == 7:
            if login_case == "funding":
                assert len(h.probes) == 5
            assert (
                h.requests == 1
                and not h.messages
                and seen.count(("POST", "select"))
                == (3 if login_case == "funding" else 2)
            )
        if asset == 8:
            assert (
                len(h.calls) == 2
                and not h.messages
                and seen.count(("POST", "select")) == 2
            )
        if asset == 9:
            assert (
                len(h.calls) == 1
                and not h.messages
                and seen.count(("POST", "select")) == 1
            )
        if asset in (10, 11):
            assert inspected == ["window", "detail"]
            assert not h.messages and ("POST", "select") not in seen
        if asset in (4, 5, 6, 7, 8, 9, 10, 11):
            assert ("GET", "callback") in seen
            assert h.tokens == h.revoked == 1 and h.signed == 0 and submissions == 0
            assert not h.app.state.chia_cloud.sessions and not h.book.waiting()
            return
        if asset == 3:
            assert ("GET", "callback") in seen and ("POST", "disconnect") in seen
            assert h.tokens == h.revoked == 1 and h.signed == submissions == 0
            assert not h.book.waiting()
            return
        assert ("GET", "callback") in seen
        assert h.tokens == h.signed == h.revoked == submissions == 1
        if asset == 0 and login_case == "unindexed":
            (sent,) = writes
            assert reads and "fromAddressIndex" not in sent
            assert sent["autoSubmit"] is sent["splitInputCoins"] is False
        assert receipts >= 1 and len(h.book.waiting()) == 1
        assert rejections == int(asset == 1)
        await h.orders.state.generation_sols_observer.run_once()
        (match,) = h.book.catalog()["suggestedMatches"]
        assert match["paymentAsset"] == h.qs[asset].asset
        assert len(match["orderIds"]) == 1
    finally:
        server.should_exit = True
        await task
