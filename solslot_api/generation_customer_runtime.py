"""First-class fresh customer workflow. Reads never select, sign or submit."""
from __future__ import annotations
import asyncio,hashlib,json,re,secrets,time,logging
from dataclasses import dataclass
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from .generation_coin_evidence import primary_network_matches
from .generation_customer_context import current_customer_launch_bindings
from .generation_customer_launch import CustomerLaunchConsent
from .generation_customer_execution import prepare_customer_operation,saved_customer_operation,verify_customer_creation,validate_customer_bundle
from .generation_customer_store import CustomerRegistrationConflict
from .public_registration_funding import busy, superseded, unfunded, preview_status, review_id
from .generation_operations import submit_saved_operation
from .singleton_launcher import launcher_coin_for_parent
from .evm_auth import normalize_evm_address

logger=logging.getLogger(__name__)

def customer_binding_profile(generation,b):
    """Fingerprint the native bindings already validated for this read."""
    fields={'generationId':generation,'preparationManifest':'0x'+b.preparation_manifest.hex(),
        'poolLauncherId':'0x'+b.pool_launcher.hex(),'bridgePolicyHash':'0x'+b.bridge_policy.hex(),
        'vaultModuleHash':'0x'+b.vault_module.hex(),'network':getattr(b, 'network', 'testnet11')}
    digest='0x'+hashlib.sha256(json.dumps(fields,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return fields,digest

def normalized_owner(owner,auth_type):
    if auth_type=='evm':return normalize_evm_address(owner)
    if auth_type!='chia_bls' or not isinstance(owner,str):raise ValueError('unsupported customer wallet')
    from chia_rs import G1Element
    value=owner.lower()
    if re.fullmatch(r'0x[0-9a-f]{96}',value) is None:raise ValueError('a full Chia owner public key is required')
    point=G1Element.from_bytes(bytes.fromhex(value[2:]))
    if point==G1Element():raise ValueError('a nonidentity Chia owner public key is required')
    return '0x'+bytes(point).hex()

@dataclass(frozen=True)
class CustomerCreationPolicy:
    generation_id:str
    allowed_parent_ids:frozenset[str]
    maximum_parent_mojos:int
    fee_cap_mojos:int
    issued_at:int
    expires_at:int|None
    allowed_fee_ids:frozenset[str]=frozenset()
    maximum_fee_parent_mojos:int=1_000_000_000
    network:str='testnet11'
    allocated_mojos:int=0
    seed_amounts:tuple=()

    @property
    def public(self):
        return self.expires_at is None


    def validate(self,generation,now):
        if (self.network not in ('testnet11','mainnet') or self.generation_id!=generation or not isinstance(self.allowed_parent_ids,frozenset)
                or not 1<=len(self.allowed_parent_ids)<=32
                or any(re.fullmatch(r'0x[0-9a-f]{64}',v) is None for v in self.allowed_parent_ids)
                or not isinstance(self.allowed_fee_ids,frozenset) or not 1<=len(self.allowed_fee_ids)<=32
                or any(re.fullmatch(r'0x[0-9a-f]{64}',v) is None for v in self.allowed_fee_ids)
                or self.allowed_parent_ids & self.allowed_fee_ids
                or type(self.maximum_fee_parent_mojos) is not int
                or not 1<=self.maximum_fee_parent_mojos<=(10_000_000_000_000 if self.public else 1_000_000_000_000)
                or type(self.maximum_parent_mojos) is not int or not 1<=self.maximum_parent_mojos<=1_000_000_000_000
                or type(self.fee_cap_mojos) is not int
                or not (1 <= self.fee_cap_mojos <= 1_000_000_000
                        or (self.public and self.network == 'mainnet'
                            and self.fee_cap_mojos == 100_000_000_000
                            and self.maximum_fee_parent_mojos >= self.fee_cap_mojos))
                or type(self.issued_at) is not int or self.issued_at>now
                or (not self.public and (type(self.expires_at) is not int
                    or not now<self.expires_at<=self.issued_at+172800))):
            raise ValueError('the reviewed bounded customer funding window is unavailable')
        if self.public:
            amounts = dict(self.seed_amounts)
            if (self.network != 'mainnet' or type(self.allocated_mojos) is not int
                    or not 1 <= self.allocated_mojos <= 10_000_000_000_000
                    or set(amounts) != self.allowed_parent_ids | self.allowed_fee_ids
                    or len(amounts) != len(self.seed_amounts)
                    or any(type(v) is not int or not 1 <= v <= (
                        self.maximum_parent_mojos if k in self.allowed_parent_ids else self.maximum_fee_parent_mojos)
                        for k,v in amounts.items()) or sum(amounts.values()) != self.allocated_mojos):
                raise ValueError('public registration requires a finite, exact Mainnet allocation')
        return self

def _preview_candidates(available, *, bindings, owner, auth_type, preview, now):
    """Rank only unheld public inputs. Unsigned previews never reserve a coin.

    Rendezvous hashing keeps the relative order stable across restarts and
    changes to the other inputs. Prefer a valid prior preview, even if another
    coin has since become available. The caller still verifies each coin.
    """
    preferred = None
    if (preview is not None and preview.bindings == bindings
            and preview.owner == owner and preview.auth_type == auth_type
            and now < preview.expires_at):
        preferred = '0x' + preview.funding_coin_id.hex()
    prefix = b'solslot-public-preview-v1/' + auth_type.encode() + b'/' + owner.encode() + b'/'

    def rank(coin):
        return coin != preferred, hashlib.sha256(prefix + coin.encode('ascii')).digest(), coin

    return sorted(available, key=rank)


class GenerationCustomerRuntime:
    def __init__(self,*,settings,index,provider,store,journal,registry,faucet=None,policy=None,submitter=None,clock=time.time, public_funding=None, genesis_vaults=None):
        self.settings,self.index,self.provider=settings,index,provider
        self.store,self.journal,self.registry=store,journal,registry
        self.faucet,self.policy,self.submitter=faucet,policy,submitter
        self.public_funding = public_funding
        self.genesis_vaults = genesis_vaults
        self.public_last_attempt = {}
        self.login_observation_guard = asyncio.Lock()
        self.clock=clock;self.guard=asyncio.Lock()
        # A persisted projection is not admitted after restart until this process
        # independently reconstructs its native ancestry. GETs never refresh it.
        self.verified_observations={}
        self.observer_health={'lastCheckedAt':None,'status':'STARTING','pendingCount':0,'errorCount':0}
        if store.generation_id!=journal.generation_id or store.generation_id!=settings.deployment_generation_id:
            raise ValueError('customer runtime stores must share the exact generation')
        if store.network != settings.network or journal.network != settings.network:
            raise ValueError('customer runtime stores must share the reviewed network')

    def profile(self):
        """Only the already verified background projection supplies authority."""
        generation=self.store.generation_id
        base={'schema':'solslot.current-customer-profile.v1','generationId':generation,'network':self.settings.network,
            'registrationEnabled':False,'requiresFreshIdCheck':True,'earlierVaultsAdmitted':False,
            'pollAfterSeconds':30}
        try:
            b=current_customer_launch_bindings(self.settings,self.index,now=int(self.clock()))
            fields,digest=customer_binding_profile(generation,b)
            enabled=bool(getattr(self.settings,'generation_customer_enabled',False) and self.faucet is not None
                and self.policy is not None and self.submitter is not None
                and self.policy.network == b.network and getattr(self.faucet,'network',None) == b.network)
            if enabled:
                try:self.policy.validate(generation,int(self.clock()))
                except ValueError:enabled=False
            return {**base,'status':'READY','registrationEnabled':enabled,'bindings':fields,'profileHash':digest,
                'feeCapMojos':str(self.policy.fee_cap_mojos) if enabled else None,
                'nextAction':'CONNECT_WALLET' if enabled else 'REGISTRATION_NOT_ENABLED'}
        except (ValueError,OSError):
            return {**base,'status':'UNAVAILABLE','code':'CURRENT_CUSTOMER_AUTHORITY_UNAVAILABLE',
                'message':'Vault registration is temporarily unavailable. Your saved progress is preserved.'}

    def _writable(self,generation):
        if generation!=self.store.generation_id or not getattr(self.settings,'generation_customer_enabled',False):
            raise ValueError('fresh customer registration is not enabled for this generation')
        if self.faucet is None or self.policy is None:raise ValueError('the separate customer signer is unavailable')
        self.policy.validate(generation,int(self.clock()))
        if self.policy.network != self.settings.network or getattr(self.faucet,'network',None) != self.policy.network:
            raise ValueError('customer funding must match the approved network')
        return current_customer_launch_bindings(self.settings,self.index,now=int(self.clock()))

    def genesis_owner(self, owner, auth_type):
        if getattr(self.settings, 'network', None) != 'mainnet':
            return None
        return self.genesis_vaults.by_owner.get((auth_type, owner)) if self.genesis_vaults else None

    def genesis_launcher(self, launcher):
        if getattr(self.settings, 'network', None) != 'mainnet':
            return None
        return self.genesis_vaults.by_launcher.get(launcher) if self.genesis_vaults else None

    async def lookup_owner(self, owner, auth_type):
        genesis=self.genesis_owner(owner,auth_type)
        if not genesis:
            return self.store.confirmed_owner(owner,auth_type)
        await self.genesis_vaults.observe(self,genesis)
        return dict(generationId=self.store.generation_id,network=self.settings.network,
            vaultLauncherId='0x'+genesis.launcher.hex(),authType=auth_type,owner=owner,registrationConfirmed=True,
            identityStatus='CHECK_AFTER_SIGN_IN',requiresOwnerSignIn=True,origin='GENESIS')

    async def prepare_review(self,owner,auth_type,generation,browser_hash,preview=None):
        owner=normalized_owner(owner,auth_type)
        approved_owner = getattr(self.settings, 'generation_customer_creation_owner', None)
        if approved_owner and owner != normalized_owner(approved_owner, auth_type):
            raise ValueError('Creation funding is reserved for the selected wallet')
        async with self.guard:
            b=self._writable(generation);now=int(self.clock())
            if not self.public_funding:self.store.expire_unsigned(now=now)
            if self.genesis_owner(owner,auth_type) or self.store.confirmed_owner(owner,auth_type):raise CustomerRegistrationConflict('reconnect the existing current-generation vault')
            existing=(self.registry.get_by_evm(owner) if auth_type=='evm'
                else self.registry.get_by_bls(bytes.fromhex(owner[2:])))
            if existing is not None:
                raise CustomerRegistrationConflict('prove and reconnect the existing current-generation custody before preparing another vault')
            retained=self.store.active_owner_review(owner,auth_type,browser_hash=browser_hash,now=now)
            if retained is not None:return self.status(retained['registrationId'],browser_hash)
            held=self.store.held_funding_ids()|self.journal.reserved_input_coin_ids()
            from .generation_recipient_execution import _funding_coin
            async with asyncio.timeout(20):
                if not primary_network_matches(await self.provider.get_network_info_primary(), b.network):
                    raise ValueError('the primary node must match the approved customer network')
                heads = self.public_funding.heads('creation') if self.public_funding else {}
                available = set(heads) if self.public_funding else self.policy.allowed_parent_ids
                if self.public_funding and available and available <= held:raise busy()
                candidates = (_preview_candidates(
                    available - held, bindings=b, owner=owner, auth_type=auth_type,
                    preview=preview, now=now,
                ) if self.public_funding else sorted(available - held))
                for identity in candidates:
                    raw=await self.provider.get_coin_record_by_name_primary(identity)
                    try:coin=_funding_coin(raw,identity)
                    except ValueError:continue
                    if coin.puzzle_hash!=self.faucet.address_puzzle_hash or coin.amount>self.policy.maximum_parent_mojos:continue
                    if self.public_funding:
                        if heads[identity]!=int(coin.amount):continue
                        if (preview is not None and preview.bindings==b and preview.owner==owner and preview.auth_type==auth_type
                                and preview.funding_coin_id==coin.name() and now < preview.expires_at):
                            return preview_status(preview,now)
                    consent=CustomerLaunchConsent(b,bytes32(secrets.token_bytes(32)),owner,auth_type,coin.name(),launcher_coin_for_parent(coin).name(),now+300)
                    if self.public_funding:return preview_status(consent,now)
                    self.store.reserve(consent,now=now,browser_hash=browser_hash)
                    identity='0x'+hashlib.sha256(json.dumps(consent.message(),sort_keys=True,separators=(',',':')).encode()).hexdigest()
                    return self.status(identity,browser_hash)
            if self.public_funding:raise unfunded()
            raise ValueError('no reviewed customer funding input is currently available')

    def status(self,identity,browser_hash,preview=None):
        """Pure durable reads: no node, registry update, key, reservation or JWT."""
        if self.public_funding and not self.store.has_registration(identity):
            if preview is None or review_id(preview)!=identity:raise superseded()
            return preview_status(preview,int(self.clock()))
        self.store.require_browser(identity,browser_hash)
        row=self.store.status(identity,now=int(self.clock()))
        op=saved_customer_operation(self.store,self.journal,identity) if row['stage']=='AUTHORIZED' else None
        confirmed=self.store.confirmation(identity)
        if op is not None:
            row={**row,'stage':op['stage'],'operationId':op['operationId'],'transactionId':op['transactionId'],
                'errorCode':op.get('errorCode'),'feeCapMojos':op['feeCapMojos']}
        if confirmed is not None:
            row={**row,'stage':'VAULT_READY','registrationConfirmed':True,'transactionId':confirmed['transaction_id'],
                'confirmedHeight':confirmed['confirmed_height'],'currentVaultCoinId':confirmed['vault_coin_id']}
        consent=self.store.status(identity,now=int(self.clock()))['review']
        from .generation_customer_store import read_consent
        value=read_consent(consent)
        next_action = {
            'VAULT_READY': 'CONNECT_CONFIRMED_VAULT',
            'REVIEW_READY': 'APPROVE_CREATION_IN_WALLET',
            'CONSENT_EXPIRED': 'RENEW_UNSIGNED_REVIEW',
            'EXPIRED_UNSIGNED': 'RENEW_UNSIGNED_REVIEW',
            'AUTHORIZED': 'RESUME_PREPARATION',
            'PREPARED': 'SUBMIT_REGISTRATION',
            'DISPATCHING': 'CHECK_SAVED_TRANSACTION',
            'RECONCILING': 'CHECK_SAVED_TRANSACTION',
            'CONFIRMED': 'VERIFY_VAULT_CREATION',
        }.get(row['stage'], 'WAIT_FOR_CONFIRMATION')
        authority_available=True
        try:current_customer_launch_bindings(self.settings,self.index,now=int(self.clock()))
        except (ValueError,OSError):authority_available=False
        return {**row,'currentAuthorityAvailable':authority_available,
            'typedData':value.typed_data() if value.auth_type=='evm' else None,
            'messageHex':'0x'+value.bls_message().hex() if value.auth_type=='chia_bls' else None,
            'requiresFreshIdCheck':True,'nextAction':next_action,'pollAfterSeconds':30 if confirmed else 5}

    async def authorize(self,identity,signature,browser_hash,generation,preview=None):
        async with self.guard:
            bindings=self._writable(generation)
            if self.public_funding and not self.store.has_registration(identity):
                now=int(self.clock())
                if (preview is None or review_id(preview)!=identity or preview.bindings!=bindings or
                        preview.expires_at<=now or preview.message()['fundingCoinId'] not in self.public_funding.heads('creation')):
                    raise superseded()
                from solslot_puzzles.vault_driver import AUTH_TYPE_BLS
                _,auth=preview.verified_owner(signature,now)
                registered=(self.registry.get_by_bls(bytes.fromhex(preview.owner[2:])) if auth==AUTH_TYPE_BLS
                            else self.registry.get_by_evm(preview.owner))
                if (self.genesis_owner(preview.owner,preview.auth_type) or registered is not None or
                        self.store.confirmed_owner(preview.owner,preview.auth_type)):
                    raise CustomerRegistrationConflict('reconnect the existing vault')
                try:self.store.reserve(preview,now=now,browser_hash=browser_hash,verified_signature=signature)
                except CustomerRegistrationConflict:raise superseded()
            self.store.require_browser(identity,browser_hash)
            self.store.accept_signature(identity,signature,now=int(self.clock()))
            return await self._prepare_authorized(identity,browser_hash)

    async def prepare_authorized(self,identity,browser_hash,generation):
        """Resume saved consent after a lost response without another signature."""
        async with self.guard:
            self._writable(generation)
            self.store.require_browser(identity,browser_hash)
            return await self._prepare_authorized(identity,browser_hash)

    async def _prepare_authorized(self,identity,browser_hash):
        await prepare_customer_operation(identity,self.policy.fee_cap_mojos,store=self.store,journal=self.journal,
            settings=self.settings,index=self.index,provider=self.provider,faucet=self.faucet,
            maximum_parent_amount=self.policy.maximum_parent_mojos,clock=self.clock)
        return self.status(identity,browser_hash)

    async def submit(self,identity,browser_hash,generation):
        async with self.guard:
            self._writable(generation);self.store.require_browser(identity,browser_hash)
            op=saved_customer_operation(self.store,self.journal,identity)
            if op is None:raise ValueError('the exact signed customer operation is not prepared')
            if self.submitter is None:raise ValueError('the reviewed customer fee submitter is unavailable')
            await self._submit_exact(op)
            return self.status(identity,browser_hash)

    async def _submit_exact(self,op):
        from .protocol_submission import ProtocolSubmissionError
        if self.public_funding and op['stage'] in ('SUBMITTED', 'CONFIRMED'):
            return  # The exact transaction is already in the mempool or on chain.
        try:
            return await submit_saved_operation(self.journal,op['operationId'],self.submitter,clock=self.clock,
                customer_network=self.settings.network)
        except ProtocolSubmissionError as exc:
            if self.public_funding and exc.code == 'NO_ELIGIBLE_FEE_COIN':
                raise unfunded() from exc
            raise

    async def fulfill_public_requests_once(self):
        """Finish a signed Create instruction after a lost response. Never process a preview or a v2 review."""
        if not self.public_funding:
            return
        async with self.guard:
            now=int(self.clock())
            self.store.expire_unsigned(now=now)  # release only expired legacy, unsigned reservations
            pending=self.public_funding.signed_requests()
            self.public_last_attempt={k:v for k,v in self.public_last_attempt.items() if k in pending}
            for identity in pending:
                if now-self.public_last_attempt.get(identity,0)<60:
                    continue
                self._writable(self.store.generation_id)
                self.public_last_attempt[identity]=now
                operation=await prepare_customer_operation(identity,self.policy.fee_cap_mojos,
                    store=self.store,journal=self.journal,settings=self.settings,index=self.index,
                    provider=self.provider,faucet=self.faucet,maximum_parent_amount=self.policy.maximum_parent_mojos,
                    clock=self.clock)
                # If funded bytes already exist, submit_saved_operation will take
                # only the original. It will never build a replacement transaction.
                await self._submit_exact(operation)

    async def reconcile_once(self):
        """Background confirmation only. Never signs, reserves or broadcasts."""
        from .state import VaultRecord
        count=0;errors=0
        pending=self.store.pending_authorized()
        for identity in pending:
            try:count+=await self._reconcile_one(identity,VaultRecord)
            except (ValueError,OSError,RuntimeError,TimeoutError) as exc:
                errors+=1
                logger.warning('customer observation unavailable (%s)',type(exc).__name__)
        for identity in self.store.confirmed_registrations():
            try:
                if self.public_funding and (not self.public_funding.has_edges(identity) or
                        self.registry.get(self.store.authorized_material(identity)[0].vault_launcher_id) is None):
                    await self._reconcile_one(identity,VaultRecord)
                observed=self.verified_observations.get(identity)
                if observed is None or int(self.clock())-observed[0]>=25:
                    await self.observe_current_vault(identity)
            except (ValueError,OSError,RuntimeError,TimeoutError) as exc:
                self.verified_observations.pop(identity,None)
                errors+=1
                logger.warning('current custody observation unavailable (%s)',type(exc).__name__)
        self.observer_health={'lastCheckedAt':int(self.clock()),'status':'DEGRADED' if errors else 'READY',
            'pendingCount':len(pending)-count,'errorCount':errors}
        return count

    async def observe_current_vault(self,identity):
        from .generation_customer_vault import resolve_registered_customer_vault
        current_customer_launch_bindings(self.settings,self.index,now=int(self.clock()))
        evidence=await resolve_registered_customer_vault(identity,store=self.store,journal=self.journal,
            settings=self.settings,index=self.index,provider=self.provider,clock=self.clock)
        now=int(self.clock())
        self.store.observe_vault(identity,evidence,now=now)
        digest=hashlib.sha256(json.dumps(evidence.public(),sort_keys=True,separators=(',',':')).encode()).hexdigest()
        self.verified_observations[identity]=(now,digest)
        return evidence

    async def login_snapshot(self,launcher):
        """On explicit sign-in, refresh a known owner's observation if the background batch is behind."""
        genesis=self.genesis_launcher(launcher)
        if genesis:
            await self.genesis_vaults.observe(self,genesis,register=True)
            return self.current_vault_snapshot(launcher)
        if not self.public_funding:
            return self.current_vault_snapshot(launcher)
        async with self.login_observation_guard:
            try:
                return self.current_vault_snapshot(launcher)
            except ValueError as exc:
                if str(exc) != 'CURRENT_CUSTOMER_CUSTODY_OBSERVATION_UNAVAILABLE':
                    raise
            identity,_=self.store.registered_vault(launcher)
            await self.observe_current_vault(identity)
            return self.current_vault_snapshot(launcher)

    def current_vault_snapshot(self,launcher):
        """Cached native projection only; never constructs or submits a spend."""
        now=int(self.clock())
        bindings=current_customer_launch_bindings(self.settings,self.index,now=now)
        genesis=self.genesis_launcher(launcher)
        if genesis:
            return self.genesis_vaults.snapshot(self,genesis,bindings)
        identity,consent=self.store.registered_vault(launcher)
        verified=self.verified_observations.get(identity)
        checked=verified[0] if verified is not None else None
        saved=self.store.vault_observation(identity)
        if (type(checked)is not int or not 0<=now-checked<=60 or saved is None or
                saved['checkedAt']!=checked or saved['vault']['generationId']!=self.store.generation_id or
                saved['vault']['vaultLauncherId']!=launcher or
                hashlib.sha256(json.dumps(saved['vault'],sort_keys=True,separators=(',',':')).encode()).hexdigest()!=verified[1]):
            raise ValueError('CURRENT_CUSTOMER_CUSTODY_OBSERVATION_UNAVAILABLE')
        signed_consent,signature,authorized_at=self.store.authorized_material(identity)
        owner_pubkey,_=signed_consent.verified_owner(signature,authorized_at)
        binding_fields, profile_hash = customer_binding_profile(self.store.generation_id, bindings)
        return {**saved,'schema':'solslot.current-customer-session.v1',
            'generationId':self.store.generation_id,'network':binding_fields['network'],
            'owner':consent.owner,'authType':consent.auth_type,
            'ownerPublicKey':'0x'+owner_pubkey.hex(),
            'registrationId':identity,'profileHash':profile_hash,
            'p2VaultPuzzleHash':'0x'+puzzle_for_p2_vault(consent.vault_launcher_id).get_tree_hash().hex(),
            'pollAfterSeconds':30}

    async def _reconcile_one(self,identity,VaultRecord):
            op=saved_customer_operation(self.store,self.journal,identity)
            if op is None or op['stage']!='CONFIRMED':return 0
            receipt=await verify_customer_creation(identity,store=self.store,journal=self.journal,
                settings=self.settings,index=self.index,provider=self.provider,clock=self.clock,
                require_unused=self.store.confirmation(identity) is None)
            if self.public_funding:
                await self.public_funding.advance(identity,receipt,self.journal,self.provider,self.faucet.address_puzzle_hash)
            consent,_,_=self.store.authorized_material(identity)
            _,owner,output=validate_customer_bundle(self.journal.protocol_bundle(op['operationId']),op['review'])
            from solslot_puzzles.vault_driver import AUTH_TYPE_BLS,AUTH_TYPE_SECP256K1
            auth=AUTH_TYPE_BLS if consent.auth_type=='chia_bls' else AUTH_TYPE_SECP256K1
            old=(self.registry.get_by_bls(owner) if auth==AUTH_TYPE_BLS else self.registry.get_by_evm(consent.owner))
            if old is not None and old.launcher_id!=consent.vault_launcher_id:raise ValueError('a different current vault already owns this wallet registration')
            self.registry.record(VaultRecord(consent.vault_launcher_id,output.puzzle_hash,
                puzzle_for_p2_vault(consent.vault_launcher_id).get_tree_hash(),auth,owner,
                consent.owner if consent.auth_type=='evm' else None,op['transactionId'],int(self.clock())))
            self.store.confirm_creation(receipt,operation_id=op['operationId'],transaction_id=op['transactionId'])
            return 1

    async def run(self):
        from .mainnet_registration_provider import registration_chain_scope
        while True:
            try:
                async with registration_chain_scope(self.provider):
                    await self.reconcile_once()
                    await self.fulfill_public_requests_once()
            except Exception as exc:
                self.observer_health={**self.observer_health,'lastCheckedAt':int(self.clock()),'status':'UNAVAILABLE'}
                logger.error('customer observer unavailable (%s)',type(exc).__name__)
            await asyncio.sleep(5 if self.observer_health['pendingCount'] else 30)

    def close(self):
        if self.submitter is not None and self.submitter.funding_store is not None:
            self.submitter.funding_store.close()

    async def verified_registration_owner(self,identity,browser_hash):
        """Session admission is an explicit POST after exact native confirmation."""
        self.store.require_browser(identity,browser_hash)
        if self.store.confirmation(identity) is None:raise ValueError('the new customer vault is not confirmed')
        # Cookie admission is consequential even though it spends nothing.
        # Recheck creation against the primary node so a saved confirmation
        # cannot admit a coin removed by a reorganization. This initial connect
        # precedes the ID stamp; later owner login is a separate signed flow.
        await verify_customer_creation(identity,store=self.store,journal=self.journal,
            settings=self.settings,index=self.index,provider=self.provider,clock=self.clock)
        consent,_,_=self.store.authorized_material(identity)
        record=self.registry.get(consent.vault_launcher_id)
        if record is None:raise ValueError('the confirmed current vault is not admitted')
        owner,_=consent.verified_owner(self.store.authorized_material(identity)[1],self.store.authorized_material(identity)[2])
        if bytes(record.owner_pubkey)!=owner:raise ValueError('the admitted current vault owner differs')
        from .credential_auth import VerifiedOwner
        return VerifiedOwner(consent.owner.lower() if consent.auth_type=='evm' else consent.owner,consent.auth_type,record)
