"""Check the exact committee bundle on the existing pinned client, with no transfer or sponsor authority."""
from .mainnet_valuation_export import check_zero_fee as _cost_and_clock

class _CommitteeQuote:
    def __init__(self, bundle, provider):
        self.inner = provider
        self.bundle = bundle
        self.checked = False
        self.validate()
    def validate(self):
        p = self.inner
        cfg = p.config
        if (p.primary is None or p.primary is not p.fallback or not cfg.primary_required or
            cfg.network != 'mainnet' or cfg.primary_url != cfg.fallback_url or
            cfg.primary_url != p.primary.base_url or not cfg.primary_url.startswith('https://') or
            not cfg.primary_url.endswith('/committee-v1') or cfg.submission_retry_count != 0 or
            not all((cfg.primary_ca_cert_path, cfg.primary_client_cert_path, cfg.primary_client_key_path))):
            raise ValueError('An authenticated, dedicated Mainnet voting channel is required')
    def __getattr__(self, name):
        return getattr(self.inner, name)
    async def get_fee_estimate(self, *, cost, target_times, require_primary):
        self.validate()
        if self.checked or require_primary is not True or target_times != [300] or type(cost) is not int or cost<=0:
            raise ValueError('Unexpected SGT preflight')
        self.checked = True
        result = await self.inner.get_fee_estimate(spend_bundle=self.bundle.to_json_dict(),
            target_times=[300], require_primary=True)
        self.validate()
        return result

async def check_zero_fee(bundle, provider, target_seconds):
    if len(bundle.coin_spends)!=4 or type(target_seconds) is not int or target_seconds!=300:
        raise ValueError('Review one full SGT holding at a time')
    exact = _CommitteeQuote(bundle, provider)
    proof = await _cost_and_clock(bundle, exact, target_seconds)
    exact.validate()
    if (not exact.checked or proof['spendBundleId'] != '0x'+bundle.name().hex()
            or proof['feeMojos'] != 0):
        raise ValueError('The exact authorization must pass native zero-fee admission')
    return proof
