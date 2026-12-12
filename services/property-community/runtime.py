"""ASGI factory for a separately hosted service, never installed in the signing process."""
import json, os
from pathlib import Path
from community import create, Store
from identity import Identity, CUSTOMER_URL

def application():
    path=Path(os.environ['COMMUNITY_DB'])
    config=Path(os.environ['COMMUNITY_CATALOG'])
    key=Path(os.environ['COMMUNITY_ALIAS_KEY_FILE'])
    if not all(p.is_absolute() for p in [path,key,config]) or len({p.resolve() for p in [path,key,config]})!=3:
        raise RuntimeError('Use distinct absolute paths for the catalog, journal and alias key.')
    generation=os.environ['COMMUNITY_GENERATION']
    auth=Identity(CUSTOMER_URL,os.environ['COMMUNITY_DESK_SESSION_URL'],generation)
    catalog=json.loads(config.read_text())
    asset_root=os.environ.get('COMMUNITY_ASSETS_ROOT')
    if asset_root and not Path(asset_root).is_absolute():
        raise RuntimeError('COMMUNITY_ASSETS_ROOT must be an absolute path to assets/properties.')
    return create(Store(path,catalog,key.read_bytes(),asset_root or None),auth)
