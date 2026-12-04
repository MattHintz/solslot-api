"""Exercise the actual production-profile startup in a fresh Python process."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys


def test_production_founder_http(tmp_path):
    from solslot_api.generation_preparation import SOURCE_KEYS
    from solslot_api.launch_control import _source_manifest_hash
    gen = "0x" + "83" * 32
    release = "synthetic-founder-profile"
    manifest = dict(kind="solslot-release-source-manifest", sourceShas={k: "cf" * 20 for k in SOURCE_KEYS},
                    network="mainnet", testOnly=False, releaseId=release, generationId=gen, evmChainId=8453)
    manifest["manifestHash"] = _source_manifest_hash(manifest)
    evidence = dict(network="mainnet", testOnly=False, releaseId=release, releaseTag=release,
                    completeReleaseManifest=True, releaseRefsVerified=True, sourceManifest=manifest,
                    manifestHash=manifest["manifestHash"])
    raw = json.dumps(evidence).encode()
    src = tmp_path / "synthetic-release.json"
    src.write_bytes(raw)
    isolate = {k: v for k, v in os.environ.items() if not k.startswith("SOLSLOT_")}
    settings = dict(runtime_environment="production", network="mainnet", launch_control_enabled="true",
                    mainnet_founder_enrollment_only="true", deployment_generation_id=gen,
                    eip712_chain_id="8453", zkpassport_evm_chain_id="1", trusted_proxy_cidrs="127.0.0.1/32",
                    protocol_artifact_api_token=secrets.token_urlsafe(40), launch_owner_claim_token=secrets.token_urlsafe(40),
                    launch_session_secret=secrets.token_urlsafe(40), launch_release_tag=release,
                    launch_source_evidence_path=str(src), launch_source_evidence_sha256=hashlib.sha256(raw).hexdigest(),
                    launch_cookie_path="/genesis-admin/mainnet/api/admin", genesis_db_path=str(tmp_path/"founders.db"),
                    public_artifact_path=str(tmp_path/"artifact.json"), bootstrap_manifest_path=str(tmp_path/"bootstrap.json"),
                    challenge_store_path=str(tmp_path/"challenges.db"))
    isolate.update({"SOLSLOT_" + k.upper(): v for k, v in settings.items()})
    sdk_path = Path(__file__).resolve().parents[1]
    isolate["PYTHONPATH"] = os.pathsep.join((str(sdk_path), isolate.get("PYTHONPATH", "")))
    result = subprocess.run([sys.executable, str(Path(__file__).resolve())], cwd=tmp_path, env=isolate,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr[-3500:]


def exercise():
    from fastapi.testclient import TestClient
    from pydantic import ValidationError
    from eth_account import Account
    from eth_account.messages import encode_typed_data
    from solslot_api.app import app
    from solslot_api.config import Settings
    from solslot_api.genesis import get_genesis_store
    from solslot_api.config import get_settings

    for wrong in (dict(network="testnet11"), dict(minting_enabled=True), dict(api_docs_enabled=True),
                  dict(mainnet_founder_enrollment_only=False), dict(launch_cookie_path="/protocol-api/admin")):
        try:
            Settings(_env_file=None, **wrong)
        except ValidationError:
            pass
        else:
            raise AssertionError("Invalid founder profile admitted")
    prefix = "/genesis-admin/mainnet/api"

    async def proxy(scope, receive, send):
        # Strip the same private URL prefix as an origin proxy; preserve browser cookie scoping.
        if scope["type"] == "http":
            assert scope["path"].startswith(prefix)
            scope = {**scope, "path": scope["path"][len(prefix):]}
        return await app(scope, receive, send)

    with TestClient(proxy, base_url="https://example.test") as c:
        base = prefix + "/admin/launch"
        def post(path, body):
            return c.post(base + path, json=body)
        assert c.get(base + "/public").json()["network"] == "mainnet"
        assert c.get(base + "/workspace").status_code == 401
        assert c.get(base + "/recipient-review").status_code == 401
        assert post("/recipient-review/prepare", {}).status_code == 401
        for path in ("/chia/push_tx", "/admin/launch/roster/freeze", "/admin/launch/progress",
                     "/admin/genesis", "/admin/launch/gates", "/customer/purchases", "/docs"):
            assert c.post(prefix + path, json={}).status_code == 404
        assert post("/claim", {"token":"unrelated-synthetic-owner-token-with-a-valid-length"}).status_code == 403
        claim = post("/claim", {"token": os.environ["SOLSLOT_LAUNCH_OWNER_CLAIM_TOKEN"]})
        assert claim.status_code == 200, claim.status_code
        assert "Secure" in claim.headers["set-cookie"] and "HttpOnly" in claim.headers["set-cookie"]
        assert "Path=/genesis-admin/mainnet/api/admin" in claim.headers["set-cookie"]
        assert c.get(base + "/workspace").json()["session"]["setup"] is True
        assert c.get(base + "/recipient-review").status_code == 403
        assert post("/recipient-review/prepare", {}).status_code == 403
        assert post("/invitations/2", {"displayName":"Founder two"}).status_code == 401
        owner = Account.create()
        request = {"token":claim.json()["ownerEnrollmentToken"], "wallet":owner.address}
        review = post("/invitations/prepare",request).json()["typedData"]
        def sign(typed):
            return "0x" + owner.sign_message(encode_typed_data(full_message=typed)).signature.hex()
        assert post("/invitations/accept",{**request,"signature":sign(review)}).json()["enrolled"]
        challenge = post("/auth/challenge", {"wallet":owner.address}).json()
        assert post("/auth/login", {"wallet":owner.address, "nonce":challenge["nonce"],
                                   "signature":sign(challenge["typedData"])}).json()["authenticated"]
        preview = c.get(base + "/recipient-review")
        assert preview.status_code == 200 and "no-store" in {v.strip() for v in preview.headers["cache-control"].split(",")}
        assert preview.json()["proposedReceivingVault"] is None and preview.json()["canSubmit"] is False
        assert post("/recipient-review", {}).status_code == 404
        assert post("/recipient-review/prepare", {}).status_code == 409
        assert post("/recipient-review/check", {}).status_code == 404
        desk = c.get(base + "/workspace").json()
        assert desk["session"]["wallet"].lower() == owner.address.lower() and desk["launch"]["network"] == "mainnet"
        assert post("/invitations/2", {"displayName":"Founder two"}).json()["slot"] == 2
        assert post("/invitations/3", {"displayName":"Founder three"}).json()["slot"] == 3
        assert get_genesis_store(get_settings()).active()["state"] == "roster_open"
        assert not getattr(app.state, "faucet", None) and not getattr(app.state, "protocol_submitter", None)


if __name__ == "__main__":
    exercise()
