"""Run the ordinary card mechanisms in their isolated service, using no public API credentials or general native transport."""
from contextlib import asynccontextmanager,suppress
import asyncio,os,pwd,stat
from pathlib import Path
from types import SimpleNamespace
from . import on_demand_binding as binding
OWNER='solslot-field-worker';UNIT='solslot-field-card-worker.service'
JOURNALS=Path('/var/lib/solslot-field-card-r1/single/journals')
def require(value):
    if not value:raise ValueError('Independent native card worker is unavailable')
def owner():
    uid=pwd.getpwnam(OWNER).pw_uid
    require(uid>0 and uid==os.geteuid() and any(UNIT in l.split(':',2)[-1].split('/') for l in Path('/proc/self/cgroup').read_text().splitlines()))
    return uid
def validate(s,b):
    uid=owner()
    require(os.getenv('SOLSLOT_ONE_NATIVE_CARD')=='1' and binding.load_binding()==b and s.runtime_environment in ('staging','production'))
    require(s.network=='testnet11' and s.stripe_mode=='test' and s.vault_card_release_sha256==b['releaseId'] and s.vault_card_release_file==str(binding.SCOPE_FILE))
    require(s.vault_card_checkout_enabled and s.vault_card_delivery_enabled and s.generation_customer_enabled and not s.stripe_settlement_enabled)
    require(s.generation_customer_public_origin==s.vault_card_return_origin=='https://solslot.com' and s.payment_kos_executor_url=='http://127.0.0.1:8794')
    require(not any(getattr(s,k,None) for k in ('chia_primary_client_key_path','chia_primary_client_cert_path','chia_primary_ca_cert_path','zkpassport_validator_mtls_key_path','zkpassport_validator_mtls_cert_path','vault_card_fee_seed_file','faucet_mnemonic','faucet_master_private_key','admin_token')))
    from . import reference_card_profile as ref
    required_puzzle=ref.PUZZLE if b['schema']==ref.SCHEMA else '0x985f94630074ea217d92a3bbe39813e9d7a1757405773a345b449b699150d8e0'
    require(s.vault_card_field_fee_socket and s.vault_card_webhook_key_file and s.stripe_restricted_key_file and s.vault_card_fee_puzzle_hash==required_puzzle)
    require((s.payment_purchase_db_path,s.stripe_delivery_db_path)==(str(JOURNALS/'purchases.sqlite3'),str(JOURNALS/'delivery.sqlite3')))
    m=JOURNALS.lstat();require(stat.S_ISDIR(m.st_mode) and m.st_uid==uid and not m.st_mode&0o022)
    for p in JOURNALS.parents:
        m=p.lstat();require(stat.S_ISDIR(m.st_mode) and m.st_uid==0 and not m.st_mode&0o022)
    for name in ('purchases','delivery','funding'):
        p=JOURNALS/(name+'.sqlite3')
        if p.exists() or p.is_symlink():
            m=p.lstat();require(stat.S_ISREG(m.st_mode) and m.st_uid==uid and m.st_nlink==1 and not m.st_mode&0o007)
    from ..config import validate_card_settlement_services
    validate_card_settlement_services(s)

@asynccontextmanager
async def lifespan(app,settings):
    from ..generation_index import load_generation_read_anchor
    from ..protocol_funding_store import ProtocolFundingStore
    from ..kos_exact_execution import KeyOfSolomonExactExecutor
    from ..vault_card_runtime import build_worker
    from ..vault_card_checkout import VaultCardCheckout
    from ..vault_card_events import run_card_events
    from .on_demand_native_reader import FieldNativeReader
    from .original_service_sockets import WorkerCurrentVault
    b=binding.load_binding();validate(settings,b);st=app.state
    index=SimpleNamespace(anchor=load_generation_read_anchor(settings))
    native=FieldNativeReader(b)
    st.settings=settings;st.coinset=native;st.generation_index=index
    st.generation_customers=WorkerCurrentVault(b,index,native);st.faucet=None;st.protocol_submitter=None
    funding=None;worker=None;tasks=[]
    try:
        await native.start()
        funding=ProtocolFundingStore(str(JOURNALS/'funding.sqlite3'));st.protocol_funding_store=funding
        st.kos_exact_executor=KeyOfSolomonExactExecutor(url=settings.payment_kos_executor_url,
            private_key_file=str(settings.payment_kos_executor_private_key_file),expected_public_key=str(settings.payment_kos_executor_public_key),
            timeout_seconds=settings.payment_kos_executor_timeout_seconds,mtls_ca_path=settings.payment_kos_executor_mtls_ca_path,
            mtls_cert_path=settings.payment_kos_executor_mtls_cert_path,mtls_key_path=settings.payment_kos_executor_mtls_key_path)
        worker=build_worker(app,settings,st.kos_exact_executor);st.stripe_delivery_worker=worker;native.worker=worker
        checkout=VaultCardCheckout.configured(settings);require(checkout and checkout.integrations());st.vault_card_checkout=checkout
        require(await st.kos_exact_executor.release_ready(checkout.native.scope.senderSourceCommit))
        await worker.start()
        tasks=[asyncio.create_task(checkout.run(app),name='original-field-reservation'),asyncio.create_task(run_card_events(app,settings),name='original-field-provider-events')]
        yield
    finally:
        for t in tasks:t.cancel()
        for t in tasks:
            with suppress(asyncio.CancelledError):await t
        if worker:await worker.stop()
        if funding:funding.close()
        await native.close()
