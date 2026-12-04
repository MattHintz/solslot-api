"""Read the three specific pre-genesis identities over authenticated TLS."""
import argparse
import asyncio
from pathlib import Path
import ssl
from urllib.parse import urlsplit
import ipaddress
import json

import httpx
from solslot_api.mainnet_validator_preflight import validate_inputs, MAINNET_GENESIS

def https_origin(s):
    p=urlsplit(s)
    if p.scheme!="https" or p.username or p.password or p.query or p.fragment or p.path not in ("","/") or not p.hostname:
        raise ValueError("Use an exact private HTTPS validator origin")
    # The original registered nodes bind private overlay addresses, never a merchant URL.
    addr=ipaddress.ip_address(p.hostname)
    networks=[ipaddress.ip_network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","fd00::/8")]
    if not any(addr in n for n in networks):
        raise ValueError("Use the signer’s private network address")
    return str(addr),p.port or 443

async def check(client,config,urls,pin):
    roster,meta,manifest=config
    if len(urls)!=3 or len({https_origin(u)[0] for u in urls})!=3:
        raise ValueError("Three distinct private signer addresses in roster order are required")
    async def one(i,u):
        r=await client.get(u.rstrip("/")+"/health");r.raise_for_status()
        expected={"purpose":"pre-genesis-validator-identity","network":"mainnet","genesisChallenge":MAINNET_GENESIS,
                  "slot":i,"publicKey":roster.validatorPubkeys[i],"generationId":roster.generationId,
                  "evmChainId":roster.evmChainId,"releaseManifestHash":manifest,"apiCommit":meta.apiCommit,
                  "protocolCommit":meta.protocolCommit,"bridgePolicyHash":roster.bridgePolicyHash,
                  "ledgerReady":True,"artifactReady":False,"signingEnabled":False,"rosterSha256":pin}
        actual=r.json()
        if not isinstance(actual,dict) or any(k not in actual or type(actual[k])!=type(v) or actual[k]!=v for k,v in expected.items()) or set(actual)!=set(expected):
            raise ValueError(f"Validator {i} does not match the pinned pre-genesis plan")
        return {"slot":i,"publicKey":actual["publicKey"],"healthyBeforeGenesis":True}
    return await asyncio.gather(*(one(i,u) for i,u in enumerate(urls)))

async def main():
    p=argparse.ArgumentParser();p.add_argument("--profile-dir",type=Path,required=True);p.add_argument("--roster-sha256",required=True)
    for s in ("ca","cert","key"):p.add_argument("--"+s,type=Path,required=True)
    p.add_argument("origins",nargs=3);a=p.parse_args()
    c=validate_inputs(a.profile_dir,a.roster_sha256)
    ssl_context=ssl.create_default_context(cafile=str(a.ca));ssl_context.load_cert_chain(str(a.cert),str(a.key))
    async with httpx.AsyncClient(verify=ssl_context,trust_env=False,timeout=10,follow_redirects=False) as client:
        return {"observedAt":__import__("time").time(),"preGenesisOnly":True,"validators":await check(client,c,a.origins,a.roster_sha256)}
if __name__=="__main__":print(json.dumps(asyncio.run(main()),indent=2))
