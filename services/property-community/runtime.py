"""ASGI factory for a separately hosted service, never installed in the signing process."""
import json, os
from pathlib import Path
from community import create, Store
from identity import Identity, CUSTOMER_URL

def application():
    path=Path(os.environ['COMMUNITY_DB'])
    config=Path(os.environ['COMMUNITY_CATALOG'])
    alias_mode=os.environ.get('COMMUNITY_ALIAS_MODE','key-file')
    if alias_mode=='journal':
        if 'COMMUNITY_ALIAS_KEY_FILE' in os.environ:
            raise RuntimeError('Do not supply a key file in journal alias mode.')
        key=None
    elif alias_mode=='key-file':
        key=Path(os.environ['COMMUNITY_ALIAS_KEY_FILE'])
    else:
        raise RuntimeError('Unknown alias mode.')
    paths=[path,config]+([key] if key else [])
    if not all(p.is_absolute() for p in paths) or len({p.resolve() for p in paths})!=len(paths):
        raise RuntimeError('Use distinct absolute paths for the catalog, journal and alias key.')
    generation=os.environ['COMMUNITY_GENERATION']
    session_mode=os.environ.get('COMMUNITY_SESSION_MODE','https')
    if session_mode=='loopback':
        if 'COMMUNITY_DESK_SESSION_URL' in os.environ:
            raise RuntimeError('Do not supply a session URL in fixed loopback mode.')
        auth=Identity.same_machine(generation)
    elif session_mode=='https':
        auth=Identity(CUSTOMER_URL,os.environ['COMMUNITY_DESK_SESSION_URL'],generation)
    else:
        raise RuntimeError('Unknown session mode.')
    catalog=json.loads(config.read_text())
    asset_root=os.environ.get('COMMUNITY_ASSETS_ROOT')
    if asset_root and not Path(asset_root).is_absolute():
        raise RuntimeError('COMMUNITY_ASSETS_ROOT must be an absolute path to assets/properties.')
    return create(Store(path,catalog,key.read_bytes() if key else None,asset_root or None,
                        alias_mode=alias_mode,generation=generation),auth)
