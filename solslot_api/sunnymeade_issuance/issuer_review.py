"""Expected starting state and valuation successors, never proof of adoption."""

from . import mint_preflight as p

CLOSE = 1797288057
# The first three hashes pin the original authority and the *projected* first
# statute/governance successors. They never establish that a vote has passed.
MINT = "0x79928f844ad60a5ad61da02748d069fc35a7f76773d541cfb773a1ddb45c4445"
STATUTES = "0xbfb12039d71768439c0dba9bb9d4a73ee5dcd02e54aed7afd961bcb400db1fb4"
GOV = "0xa344352b84cdd6bd938f22a5eec8dc7b007cfbeeb6ae409220e8eaae8efecd8d"
MARK = [p.COLLECTION, 87_000_000_000, 87_000_000_000, 1, 1797519600, 1797606000, 1]
