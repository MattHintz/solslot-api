import hashlib
import json
from datetime import UTC, datetime

import requests
from graphql import build_schema, parse, validate, validate_schema

from solslot_api.cloud_sols import (
    compatibility,
    login,
    market,
    oauth,
    offer_compare,
    offer_control,
    offer_denial,
    offer_inspection,
    owner_check,
    signature_profile,
    vault,
)

url = "https://vault.chia.net/docs/schema.graphql"
res = requests.get(url, timeout=18, allow_redirects=False)
assert res.status_code == 200 and len(res.content) < 3000000
sha = hashlib.sha256(res.content).hexdigest()
assert sha == "9fc6c619eb6e2665be2a5e08ec0ca97396fa943842f4b32ec60decbaf215c27a"
schema = build_schema(res.content.decode())
assert not validate_schema(schema)
checks = {}
for op in (
    oauth.LIST,
    compatibility.GRANTED,
    compatibility.READ,
    compatibility.LAUNCHER,
    owner_check.READ,
    owner_check.REQUEST,
    owner_check.REVIEW,
    offer_inspection.FIND,
    offer_inspection.DETAIL,
    offer_inspection.RECEIPT,
    signature_profile.MESSAGES,
    signature_profile.CUSTODY,
    offer_denial.ADDRESS,
    offer_denial.GRANTABLE,
    offer_compare.EMPTY,
    offer_compare.DRAFT,
    offer_control.MAKE,
    offer_control.PENDING,
    offer_control.READ,
    login.PRIMARY,
    login.UNINDEXED,
    login.SINGLE_RECEIVER,
    vault.SELECT,
    market.BALANCE,
    market.MAKE,
    market.READ,
):
    doc = parse(op)
    errs = validate(schema, doc)
    assert not errs, errs
    checks[doc.definitions[0].name.value] = True
out = {
    "at": datetime.now(UTC).isoformat(),
    "url": url,
    "sha256": sha,
    "checked": checks,
    "executed": 0,
}
print(json.dumps(out, indent=2))
