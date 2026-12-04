"""Select once and derive the order from its original native chain. This contains no provider key, currency signing or payment operation."""
from __future__ import annotations
import os,stat,time,secrets,tempfile
from pathlib import Path
from . import on_demand_binding as b, reference_card_profile as ref

def candidate(template,now,random_bytes=secrets.token_bytes):
    if b.sha(b.canonical(template)) not in (b.TEMPLATE_SHA,ref.TEMPLATE) or type(now)!=int or now<=0:raise ValueError('Unapproved original template or time')
    scope=dict(template['scopeFixed'],validFrom=now,paymentExpiresAt=now+7200,expiresAt=now+21600,
               authorizationNonce='0x'+random_bytes(32).hex(),batchNonce='0x'+random_bytes(32).hex());b.scope_reference(scope)
    return scope

def keep_once(path,doc):
    if path not in (b.SCOPE_FILE,b.BINDING_FILE,b.WALLET_PROFILE_FILE) or os.geteuid()!=0:raise ValueError('Original protected operator only')
    for d in path.parents:
        info=d.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode&0o022:raise ValueError('Unprotected operator source')
    raw=b.canonical(doc)
    with tempfile.NamedTemporaryFile('wb',dir=path.parent,delete=False) as f:
        tmp=Path(f.name);f.write(raw);f.flush();os.fchmod(f.fileno(),0o444);os.fsync(f.fileno())
    try:
        try:os.link(tmp,path,follow_symlinks=False)
        except FileExistsError:pass
    finally:tmp.unlink()
    fd=os.open(path.parent,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
    return b.protected_json(path)

def enroll_reference(scope):
    release=b.scope_reference(scope)
    if b.protected_json(b.SCOPE_FILE)!=scope:raise ValueError('Original selection differs')
    try:
        if b.protected_json(b.BINDING_FILE)['templateSha256']!=ref.TEMPLATE:raise ValueError('Order already uses a different wallet')
    except FileNotFoundError:pass
    doc={'releaseId':release,'templateSha256':ref.TEMPLATE}
    if keep_once(b.WALLET_PROFILE_FILE,doc)!=doc or b.funding_profile(scope)!=ref.TEMPLATE:raise ValueError('Different existing fee grant')
def select_scope(template,clock=time.time):
    """A release operator may do this once after staging. Reopening this action never extends the native clock."""
    try:scope=b.protected_json(b.SCOPE_FILE)
    except FileNotFoundError:scope=keep_once(b.SCOPE_FILE,candidate(template,int(clock())))
    b.scope_reference(scope)
    digest=b.sha(b.canonical(template))
    if digest==ref.TEMPLATE:enroll_reference(scope)
    elif digest!=b.TEMPLATE_SHA or b.funding_profile(scope)!=b.TEMPLATE_SHA:raise ValueError('Different original fee source')
    if int(clock())>=scope['paymentExpiresAt']-1950-900:raise ValueError('Original buyer window elapsed; no replacement order')
    return scope

async def native_observation(settings,provider,*,check_pending=True):
    """Run inside an original enrolled application with its existing, read-only verified primary provider."""
    from ..vault_card_native import VaultCardNative
    from ..generation_index import load_generation_read_anchor
    scope=b.protected_json(b.SCOPE_FILE);release=b.scope_reference(scope)
    if settings.network!='testnet11' or settings.stripe_mode!='test':raise ValueError('Wrong enrolled Testnet source')
    cfg=settings.model_copy(update={'vault_card_release_file':str(b.SCOPE_FILE),'vault_card_release_sha256':release})
    native=VaultCardNative.configured(cfg);anchor=load_generation_read_anchor(cfg)
    evidence=await native.from_primary(anchor,provider)
    if evidence.inventory.evidence.registry.state.pause_mask&8:raise ValueError('Native issuance is paused')
    if check_pending:
        if await native.stage(evidence,provider)!=('AVAILABLE',None):raise ValueError('Two original deed inputs unavailable')
    else:
        # Confirm the public identifiers before enrolling the separate per-purchase pending-spend read.
        # This result alone may never open admission, fund, sign, or dispatch the order.
        from ..vault_card_native import unspent
        for coin in (evidence.vault.coin,*(t.spend.coin for t in evidence.transitions)):await unspent(provider,coin)
    return b.from_verified_native(scope,evidence.order)

async def bind_from_original_provider(settings,provider,clock=time.time):
    """Derive from the enrolled chain reader. Never accept caller-supplied order data or replace an earlier binding."""
    try:retained=b.load_binding()
    except FileNotFoundError:retained=None
    if retained is not None:return retained
    observed=await native_observation(settings,provider)
    ref=b.check(observed);scope=b.protected_json(b.SCOPE_FILE)
    if observed['scope']!=scope or not scope['validFrom']<=clock()<scope['paymentExpiresAt']-1950-900:
        raise ValueError('Original purchase admission unavailable')
    saved=keep_once(b.BINDING_FILE,observed)
    if b.check(saved)!=ref:raise ValueError('A different one-order decision is already retained')
    return saved
