"""Public generation, collection, anchor and opening bill commitments."""

import re

from chia_rs.sized_bytes import bytes32

GENERATION = "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63"
COLLECTION = "0xe05f47b45c4cab9220e839ae07befe34e076cd8a21949f8414a0cd31530aef39"
BILL = "0xd2140bb5bde8ac01be5ba803f7bdc96eee45b52d6f78a6dee185abafb6d1558c"
PINS = {
    "anchor.json": "55477cb6bff7cc559bcf00cb424c7ce45a405452fa27cad498e02f4c9dc54fca",
}


class InvalidReview(ValueError):
    pass


def require(truth, code):
    if not truth:
        raise InvalidReview(code)


def h(b):
    return "0x" + b.hex()


def digest(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"0x[0-9a-f]{64}", value)
        and value != h(bytes32.zeros),
        "nonzero lowercase digest required",
    )
    return bytes32.from_hexstr(value)
