"""Read-only buyer payment eligibility from a reviewed order and confirmed Chia holds.

The service can never create orders, release stablecoins or supply a signing key. A closed or
unknown edition may still show its payment choices, but cannot produce wallet calldata.
"""

from __future__ import annotations

import asyncio
from hashlib import sha256
from pathlib import Path
import json
import re
import time

from chia_rs import SpendBundle
from chia_rs.sized_bytes import bytes32
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator
from typing import Annotated, Literal
from solslot_puzzles.payment_artifacts_v3 import (
    purchase_batch_from_json,
    PurchaseDeliveryKind,
    PaymentRail,
)
from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault

from .chia_provider import ChiaProviderError
from .config import Settings, get_settings
from .generation_customer_portfolio_routes import _owner_context
from .generation_customer_routes import Identity
from .generation_coin_evidence import read_confirmed_coin
from .generation_registry_evidence import _spend
from .holder_cash_journal import hx
from .holder_cash_routes import PRIVATE, auth
from .inventory_extension_chain import verify_signature
from .sols_swap_execution import _primary_peak

Id = Annotated[str, Field(pattern=r"^0x[0-9a-f]{64}$")]
Addr = Annotated[str, Field(pattern=r"^0x[0-9a-f]{40}$")]
RAILS = ((84532, "USDC"), (84532, "USDT"), (11155111, "USDC"), (11155111, "USDT"))
router = APIRouter(prefix="/customer/vaults", tags=["property-payments"])


class Grant(BaseModel):
    """Immutable operator-reviewed order. All native spend and payment identities are re-derived."""

    model_config = ConfigDict(extra="forbid", strict=True)
    network: Literal["testnet11"]
    generationId: Id
    editionId: Id
    vaultLauncherId: Id
    payer: Addr
    escrow: Addr
    escrowCodeHash: Id
    token: Addr
    tokenCodeHash: Id
    merchant: Addr
    gateway: Addr
    sourceSelector: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,19}$")]
    hubSelector: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,19}$")]
    chainId: Literal[84532, 11155111]
    symbol: Literal["USDC", "USDT"]
    localPaymentId: Id
    maxBridgeWei: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]{0,29})$")]
    artifacts: dict
    signedHold: Annotated[
        str, Field(min_length=10, max_length=4_000_000, pattern=r"^[0-9a-f]+$")
    ]
    heldCoins: Annotated[list[Id], Field(min_length=1, max_length=25)]

    @model_validator(mode="after")
    def sane(self):
        if (
            len(set(self.heldCoins)) != len(self.heldCoins)
            or len({self.escrow, self.token, self.gateway}) != 3
            or any(
                x == "0x" + "0" * (len(x) - 2)
                for x in (
                    self.payer,
                    self.escrow,
                    self.token,
                    self.gateway,
                    self.merchant,
                    self.tokenCodeHash,
                    self.escrowCodeHash,
                    self.localPaymentId,
                )
            )
            or max(int(self.sourceSelector), int(self.hubSelector)) >= 2**64
        ):
            raise ValueError("Invalid settlement identities.")
        return self


def _now():
    return int(time.time())


def trusted_grants(settings):
    path, expected = settings.holder_evm_orders_file, settings.holder_evm_orders_sha256
    if not path and not expected:
        return []
    if not path or not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("Missing EVM release identity.")
    with Path(path).open("rb") as f:
        data = f.read(12_000_001)
    if len(data) > 12_000_000 or sha256(data).hexdigest() != expected:
        raise ValueError("Unrecognized EVM release.")
    rows = json.loads(data)
    if type(rows) is not list or len(rows) > 50:
        raise ValueError("Invalid EVM order release.")
    return [Grant.model_validate(x) for x in rows]


def matches_reservation(sp, a):
    from chia.types.blockchain_format.program import Program
    from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
        SINGLETON_MOD,
        SINGLETON_MOD_HASH,
    )
    from solslot_puzzles import load_puzzle

    full = Program.from_serialized(sp.puzzle_reveal)
    top, args = full.uncurry()
    struct, inner = list(args.as_iter())
    module, curry = inner.uncurry()
    if top != SINGLETON_MOD or module not in tuple(
        load_puzzle(n)
        for n in (
            "generation_primary_inventory_v1.clsp",
            "generation_primary_inventory_v2.clsp",
            "generation_primary_inventory_v3.clsp",
        )
    ):
        raise ValueError("Reservation is not a governed SmartDeed.")
    f = list(curry.as_iter())
    if (
        len(f) != 24
        or struct != Program.to((SINGLETON_MOD_HASH, (a.deed_launcher_id, f[6])))
        or full.get_tree_hash() != sp.coin.puzzle_hash
    ):
        raise ValueError("The held singleton is not this deed.")
    immutable = [
        a.network.encode("ascii"),
        a.deed_launcher_id,
        a.collection_id,
        a.metadata_root,
        a.metadata_anchor_id,
        a.share_ppm,
        a.base_amount_minor,
        a.technology_fee_bps,
        a.technology_fee_minor,
        a.subtotal_minor,
        a.protocol_treasury_puzzle_hash,
    ]
    if f[9:20] != [Program.to(i) for i in immutable]:
        raise ValueError("The signed deed terms differ from this purchase.")
    _, amount, solution = list(Program.from_serialized(sp.solution).as_iter())
    expected = [
        sp.coin.name(),
        sp.coin.parent_coin_info,
        sp.coin.puzzle_hash,
        1,
        a.vault_launcher_id,
        a.vault_p2_puzzle_hash,
        a.zkpassport_root,
        a.authorization_nonce,
        a.authorization_expires_at,
        a.quote_expires_at,
        int(a.rail),
        a.rail_chain_id,
        a.rail_asset_id,
        a.rail_asset_decimals,
        a.rail_amount,
        a.oracle_round_hash,
        a.oracle_price_usd_minor_per_asset,
        a.source_evidence_root,
        int(a.purchase_kind),
        a.presale_terms_hash,
        a.quote_expires_at,
    ]
    bits = list(solution.as_iter())
    if (
        amount.as_int() != 1
        or len(bits) != 22
        or bits[:-1] != [Program.to(v) for v in expected]
    ):
        raise ValueError("The confirmed reservation names another payment or vault.")


async def check_order(node, snapshot, g, now):
    b = purchase_batch_from_json(g.artifacts)
    vault = bytes32.from_hexstr(g.vaultLauncherId)
    dest = puzzle_hash_for_p2_vault(vault)
    # Recompute every deed's identity, price, receiving vault, token, and Chia quote from its program.
    if (
        hx(b.vault_launcher_id) != g.vaultLauncherId
        or snapshot["p2VaultPuzzleHash"] != hx(dest)
        or snapshot["vault"]["identityVerified"] is not True
        or len(b.artifacts) != len(g.heldCoins)
        or not all(
            a.rail == PaymentRail.EVM_TEST_USD
            and a.network == "testnet11"
            and a.delivery_kind == PurchaseDeliveryKind.SMARTDEED
            and a.vault_launcher_id == vault
            and a.vault_p2_puzzle_hash == dest
            and a.rail_chain_id == g.chainId
            and int.from_bytes(bytes(a.rail_asset_id)[:12], "big") == 0
            and "0x" + a.rail_asset_id.hex()[-40:] == g.token
            and a.rail_asset_decimals == 6
            and a.rail_amount > 0
            and hx(a.zkpassport_root) == snapshot["vault"]["identityAttestRoot"]
            and now + 90 < min(a.quote_expires_at, a.authorization_expires_at)
            and a.quote_expires_at <= now + 1800
            for a in b.artifacts
        )
    ):
        raise ValueError(
            "The held deeds or verified vault no longer match the signed purchase."
        )
    if (await node.get_network_info_primary()).get("network_name") != "testnet11":
        raise ValueError("Wrong Chia network.")

    signed = SpendBundle.from_bytes(bytes.fromhex(g.signedHold))
    verify_signature(signed, "testnet11")
    if len(signed.coin_spends) != len(g.heldCoins):
        raise ValueError("Reservation has an unexpected input.")
    # These are the exact native input spends and child identities committed by the release.
    # A spend from another block, another purchase or a re-used child cannot authorize payment.
    reads = asyncio.Semaphore(6)

    async def one_deed(sp, coin_id, a, peak):
        matches_reservation(sp, a)
        orig = read_confirmed_coin(
            await node.get_coin_record_by_name_primary(hx(sp.coin.name())),
            sp.coin.name(),
        )
        if orig.coin != sp.coin or not 0 < orig.spent_height <= peak - 2:
            raise ValueError("Reservation is not confirmed.")
        if (
            _spend(
                await node.get_puzzle_and_solution_primary(
                    hx(sp.coin.name()), orig.spent_height
                ),
                sp.coin,
            )
            != sp
        ):
            raise ValueError("Reservation has been replaced.")
        cid = bytes32.from_hexstr(coin_id)
        child = read_confirmed_coin(
            await node.get_coin_record_by_name_primary(coin_id), cid
        )
        if (
            child.coin.parent_coin_info != sp.coin.name()
            or child.coin.amount != 1
            or child.spent_height
            or child.confirmed_height != orig.spent_height
        ):
            raise ValueError("The deed is no longer held for delivery.")
        return child.confirmed_height

    async def held(sp, coin_id, artifact, peak_height):
        async with reads:
            return await one_deed(sp, coin_id, artifact, peak_height)

    # A different header at the same height is a reorganization. An ordinary new
    # block gets one fresh read so a paying customer need not restart checkout.
    for _ in range(2):
        anchor = await _primary_peak(node)
        heights = await asyncio.gather(
            *(
                held(sp, cid, a, anchor[0])
                for sp, cid, a in zip(
                    signed.coin_spends, g.heldCoins, b.artifacts, strict=True
                )
            )
        )
        if len(set(heights)) != 1:
            raise ValueError("The deeds were reserved in different blocks.")
        latest = await _primary_peak(node)
        if latest == anchor:
            break
        if latest[0] <= anchor[0]:
            raise ValueError("The reservation needs a fresh chain check.")
    else:
        raise ValueError("The reservation changed while checking.")
    return {
        **g.model_dump(exclude={"signedHold", "heldCoins"}),
        "purchaseId": hx(b.purchase_id),
        "batchHash": hx(b.batch_hash),
        "amountAtomic": str(b.total_rail_amount),
        "quantity": len(b.artifacts),
        "holdHeight": heights[0],
    }


@router.get("/{launcher}/property-payment-options/{edition}")
async def options(
    launcher: Identity,
    edition: Identity,
    quantity: int,
    request: Request,
    response: Response,
    context=Depends(_owner_context),
    settings: Settings = Depends(get_settings),
):
    if not 1 <= quantity <= 25:
        raise HTTPException(422, detail="Choose between one and 25 deeds.")
    response.headers.update(PRIVATE)
    runtime, _ = context
    snapshot = auth(launcher, request, runtime, settings, False)
    rows = []
    try:
        grants = [
            g
            for g in trusted_grants(settings)
            if (g.generationId, g.vaultLauncherId, g.editionId, len(g.heldCoins))
            == (snapshot["generationId"], launcher, edition, quantity)
        ]

        async def choice(chain, symbol):
            group = [g for g in grants if (g.chainId, g.symbol) == (chain, symbol)]
            row = dict(
                chainId=chain,
                symbol=symbol,
                state="unavailable",
                reason="This edition has no open checkout for this payment method.",
            )
            if (
                len(group) == 1
                and settings.alpha_writes_enabled
                and snapshot["vault"]["identityVerified"]
            ):
                try:
                    from .launch_gates import require_operation_gate

                    require_operation_gate(settings, "purchases")
                    async with asyncio.timeout(15):
                        order = await check_order(
                            runtime.provider, snapshot, group[0], _now()
                        )
                    row.update(
                        state="ready",
                        reason="Deeds reserved. Review your payment before opening a wallet.",
                        order=order,
                    )
                except (
                    ValueError,
                    TypeError,
                    KeyError,
                    TimeoutError,
                    ChiaProviderError,
                    HTTPException,
                ):
                    row.update(
                        state="waiting",
                        reason="We could not confirm the reservation. Your wallet will not be asked to pay.",
                    )
            return row

        rows = await asyncio.gather(*(choice(chain, symbol) for chain, symbol in RAILS))
        again = auth(launcher, request, runtime, settings, False)

        def identity(s):
            v = s["vault"]
            return (
                s["generationId"],
                s["owner"].lower(),
                s["authType"],
                s["p2VaultPuzzleHash"],
                v["vaultLauncherId"],
                v["currentCoinId"],
                v["identityVerified"],
                v["identityAttestRoot"],
            )

        if identity(again) != identity(snapshot):
            raise ValueError("The receiving vault changed.")
    except (ValueError, KeyError, TypeError, OSError):
        raise HTTPException(
            503,
            detail="The available payment methods could not be checked.",
            headers=PRIVATE,
        ) from None
    return {
        "schema": "solslot.property-payment-options.v1",
        "generationId": snapshot["generationId"],
        "vaultLauncherId": launcher,
        "network": "testnet11",
        "editionId": edition,
        "quantity": quantity,
        "methods": rows,
    }
