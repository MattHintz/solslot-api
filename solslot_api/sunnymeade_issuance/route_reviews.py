"""Read-only Sunnymeade route descriptions. No wallets, RPC, storage or publication."""

import json
from hashlib import sha256

from chia.types.blockchain_format.program import Program
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_statutes import canonical_records
from solslot_puzzles.protocol_statutes_v1 import BridgeRoute, keyed_root

from solslot_api.generation_execution import StatuteIntent

PINS = {
    "3bb77893423c536e556adbd9c9c4fc60cff3ffa000371020fec07d6bc6bce122",
    "62387fd06e218c2775f535cb5a63b784d5442c0b87bce1976b3568b33b4e3bfc",
    "09a648648b5d6905a92eeb5d3394f8079c6e8ed88921867fa4bb29564f862416",
}


def h(value):
    return "0x" + value.hex()


MAINNET_BATCH_CAT_IDS = frozenset(
    {
        "0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e",  # Ethereum USDC
        "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",  # Base USDC
        "0x634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c",  # Ethereum USDT
    }
)


def verify(card):
    """Verify a single projected card without another ballot, review, or deployment file."""
    if sha256(json.dumps(card, sort_keys=True).encode()).hexdigest() not in PINS:
        raise ValueError("Source view changed")
    intent = StatuteIntent.model_validate_json(json.dumps(card["statutes"]))
    generation = bytes32.from_hexstr(card["generation"])
    binding = card["binding"]
    asset = bytes32.from_hexstr(binding["chiaAssetId"])
    key = Program.to(
        [b"SOLSLOT_SUNNYMEADE_LOCAL_CAT_V1", generation, asset]
    ).get_tree_hash()
    route = BridgeRoute(key, generation, generation, asset, asset, 3, 1)
    if (
        h(asset) not in MAINNET_BATCH_CAT_IDS
        or h(key) != binding["routeKey"]
        or intent.replacement() != route
        or intent.record_kind != "ROUTE"
    ):
        raise ValueError("Unexpected CAT or route")
    changed = sorted((*intent.entries(), route), key=lambda item: bytes(item.route_id))
    new_root = keyed_root(canonical_records("ROUTE", changed))
    program = Program.to(
        [
            b"STATUTES",
            bytes32.from_hexstr(intent.component_id),
            bytes32.from_hexstr(intent.launcher_id),
            intent.revision,
            b"ROUTE",
            key,
            route.as_program_value(),
            keyed_root(intent.entries()),
            new_root,
        ]
    )
    if (
        h(new_root) != intent.next_root
        or h(program.get_tree_hash()) != card["billHash"]
    ):
        raise ValueError("Projected root or bill differs")
    return intent


CARDS = (
    {
        "ordinal": 1,
        "reviewOnly": True,
        "basis": "PROJECTED_AFTER_PRIOR_APPLICATIONS",
        "network": "mainnet",
        "generation": "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
        "anchorHash": "0x55477cb6bff7cc559bcf00cb424c7ce45a405452fa27cad498e02f4c9dc54fca",
        "requiredInitialBill": "0xd2140bb5bde8ac01be5ba803f7bdc96eee45b52d6f78a6dee185abafb6d1558c",
        "minimumVotingSeconds": 259200,
        "binding": {
            "chainId": 8453,
            "chiaAssetId": "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",
            "chiaDecimals": 3,
            "routeKey": "0xc687f157f9844654ff7e12022da3c9c68dbba7bf1c68b621e5e971251dcaa77a",
            "sourceDecimals": 6,
            "sourceToken": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
            "symbol": "USDC",
        },
        "wrappedAsset": "Base USDC",
        "billHash": "0x82528e3feefdf43e7dbcbe427eca440b2e3f0db96095057a42c198fe50c644f8",
        "statutes": {
            "componentId": "0xd4edf59c9e1f845753e9212a54e7d2e0c27c820b0f91ba611bc4ebdc4e38286c",
            "launcherId": "0x8fd1818da983137bc71116494819983287f336d1e3b8f5f3a706a23d9da9e159",
            "revision": 1,
            "recordKind": "ROUTE",
            "key": "0xc687f157f9844654ff7e12022da3c9c68dbba7bf1c68b621e5e971251dcaa77a",
            "record": [
                "0xc687f157f9844654ff7e12022da3c9c68dbba7bf1c68b621e5e971251dcaa77a",
                "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",
                "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",
                3,
                1,
            ],
            "previousRoot": "0x4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
            "nextRoot": "0xf6c92ac9bf58b62eec2765727d10c279c29a6013221a3d4143b61239afd82d74",
            "currentRecords": [],
        },
    },
    {
        "ordinal": 2,
        "reviewOnly": True,
        "basis": "PROJECTED_AFTER_PRIOR_APPLICATIONS",
        "network": "mainnet",
        "generation": "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
        "anchorHash": "0x55477cb6bff7cc559bcf00cb424c7ce45a405452fa27cad498e02f4c9dc54fca",
        "requiredInitialBill": "0xd2140bb5bde8ac01be5ba803f7bdc96eee45b52d6f78a6dee185abafb6d1558c",
        "minimumVotingSeconds": 259200,
        "binding": {
            "chainId": 1,
            "chiaAssetId": "0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e",
            "chiaDecimals": 3,
            "routeKey": "0xe5edf2ab2393b78adf9785eb1bfdeb5c1b4aafab62c08ab763b10bb6eefbef86",
            "sourceDecimals": 6,
            "sourceToken": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
            "symbol": "USDC",
        },
        "wrappedAsset": "Ethereum USDC",
        "billHash": "0xd469cc9aa77e7f5bca4959854fb56d006e032a0ab329776acbd75845a0a26aad",
        "statutes": {
            "componentId": "0xd4edf59c9e1f845753e9212a54e7d2e0c27c820b0f91ba611bc4ebdc4e38286c",
            "launcherId": "0x8fd1818da983137bc71116494819983287f336d1e3b8f5f3a706a23d9da9e159",
            "revision": 2,
            "recordKind": "ROUTE",
            "key": "0xe5edf2ab2393b78adf9785eb1bfdeb5c1b4aafab62c08ab763b10bb6eefbef86",
            "record": [
                "0xe5edf2ab2393b78adf9785eb1bfdeb5c1b4aafab62c08ab763b10bb6eefbef86",
                "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                "0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e",
                "0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e",
                3,
                1,
            ],
            "previousRoot": "0xf6c92ac9bf58b62eec2765727d10c279c29a6013221a3d4143b61239afd82d74",
            "nextRoot": "0x8906a8aef2236abfb8671caf008407fc4110f982ea896d6edfcd100b41262dd7",
            "currentRecords": [
                [
                    "0xc687f157f9844654ff7e12022da3c9c68dbba7bf1c68b621e5e971251dcaa77a",
                    "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                    "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                    "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",
                    "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",
                    3,
                    1,
                ]
            ],
        },
    },
    {
        "ordinal": 3,
        "reviewOnly": True,
        "basis": "PROJECTED_AFTER_PRIOR_APPLICATIONS",
        "network": "mainnet",
        "generation": "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
        "anchorHash": "0x55477cb6bff7cc559bcf00cb424c7ce45a405452fa27cad498e02f4c9dc54fca",
        "requiredInitialBill": "0xd2140bb5bde8ac01be5ba803f7bdc96eee45b52d6f78a6dee185abafb6d1558c",
        "minimumVotingSeconds": 259200,
        "binding": {
            "chainId": 1,
            "chiaAssetId": "0x634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c",
            "chiaDecimals": 3,
            "routeKey": "0x0afafb70a71d9698da11f81ade6835ff3728736cfddece7d4cec1eeeda7b66e3",
            "sourceDecimals": 6,
            "sourceToken": "0xdac17f958d2ee523a2206206994597c13d831ec7",
            "symbol": "USDT",
        },
        "wrappedAsset": "Ethereum USDT",
        "billHash": "0xd3b70f019b6cb87efd4dd69b8e690575346494db0d61c9e62a3f60aab7a2bb3b",
        "statutes": {
            "componentId": "0xd4edf59c9e1f845753e9212a54e7d2e0c27c820b0f91ba611bc4ebdc4e38286c",
            "launcherId": "0x8fd1818da983137bc71116494819983287f336d1e3b8f5f3a706a23d9da9e159",
            "revision": 3,
            "recordKind": "ROUTE",
            "key": "0x0afafb70a71d9698da11f81ade6835ff3728736cfddece7d4cec1eeeda7b66e3",
            "record": [
                "0x0afafb70a71d9698da11f81ade6835ff3728736cfddece7d4cec1eeeda7b66e3",
                "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                "0x634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c",
                "0x634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c",
                3,
                1,
            ],
            "previousRoot": "0x8906a8aef2236abfb8671caf008407fc4110f982ea896d6edfcd100b41262dd7",
            "nextRoot": "0x046af3840f054a856c9d3db88f4648a2b9b5596a9a6feb7ef995a04f8bf64421",
            "currentRecords": [
                [
                    "0xc687f157f9844654ff7e12022da3c9c68dbba7bf1c68b621e5e971251dcaa77a",
                    "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                    "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                    "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",
                    "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",
                    3,
                    1,
                ],
                [
                    "0xe5edf2ab2393b78adf9785eb1bfdeb5c1b4aafab62c08ab763b10bb6eefbef86",
                    "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                    "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63",
                    "0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e",
                    "0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e",
                    3,
                    1,
                ],
            ],
        },
    },
)
