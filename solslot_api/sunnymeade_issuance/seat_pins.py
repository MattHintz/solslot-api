"""Private build review only. Never emit the former pins, signatures or the worksheet."""

from hashlib import sha256
import json
from .edition_check import Acceptance
from .mint_preflight import GENERATION, PINS, require, digest, h
from .operator import IssuanceOperator
from .operator_auth import Edition

PREDECESSOR = "b251d526f569ad7c53a0ec98069e04ace54fb118ea7452ed5e1ba9b541984554"


def prior_authority(prior: bytes):
    """Verify the predecessor as data only, without evaluating its contents."""
    prefix, suffix = b"export const pins = ", b";\n"
    require(
        type(prior) is bytes and prior.startswith(prefix) and prior.endswith(suffix),
        "unrecognized Desk input",
    )
    raw = prior[len(prefix) : -len(suffix)]
    require(sha256(raw).hexdigest() == PREDECESSOR, "Desk predecessor changed")
    base = json.loads(raw)
    confirmed = base["confirmed"]
    require(
        "sunnymeadePublication" not in base
        and confirmed["generation"] == GENERATION
        and confirmed["anchor"] == "0x" + PINS["anchor.json"],
        "wrong Desk generation",
    )
    return confirmed["authority"]


async def publication_delta(
    operator: IssuanceOperator, accepted: Acceptance, prior: bytes
):
    """Compare with an independent approval. Return only the new four-hash section."""
    require(
        type(operator) is IssuanceOperator
        and type(accepted) is Acceptance
        and prior_authority(prior) == h(operator.host.anchor.registry.administrator_id)
        and callable(operator.read_edition),
        "Desk authority unavailable",
    )
    start = int(operator.host.clock())
    item = operator.read_edition()
    require(
        type(item) is Edition and item.pins == accepted, "independent approval mismatch"
    )
    result = (await operator.review()).document()
    record = result["review"]
    current = operator.read_edition()
    now = int(operator.host.clock())
    require(
        type(current) is Edition
        and current.pins == accepted
        and result["stage"] == "EDITION_REVIEW"
        and record["deedCount"] == 100
        and start <= record["checkedAt"] <= now <= start + 30
        and now < record["expiresAt"]
        and record["sourceSha256"] == accepted.source_sha256
        and record["editionHash"] == accepted.edition_hash
        and record["billHash"] == accepted.bill_hash,
        "Desk review changed or expired",
    )
    public = dict(
        sourceSha256=accepted.source_sha256,
        editionHash=accepted.edition_hash,
        billHash=accepted.bill_hash,
        termsDigest=accepted.terms_digest,
    )
    require(
        all(h(digest(value)) == value for value in public.values()),
        "invalid Desk hashes",
    )
    return {"sunnymeadePublication": public}
