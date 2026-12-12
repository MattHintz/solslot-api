"""Exercise the production factory with synthetic owner sessions, no network or delivery."""
import json
import secrets
import sqlite3
import time

from fastapi.testclient import TestClient
import pytest

from community import MEMBERS, PUBLIC, DESK
from identity import VAULT_COOKIE
from profiles import EMPTY
from runtime import application

SITE = 'https://solslot.com'
PROFILE = MEMBERS + '/account/profile'
MEMBER = MEMBERS + '/house'
VAULT = '0x' + 'ab' * 32
HEADERS = {'origin':SITE, 'sec-fetch-site':'same-origin'}
READ = dict(action='read',expectedVault=VAULT)
DETAILS = dict(fullName='  Example Member  ',displayName='Cedar Finch',email='sample@EXAMPLE.ORG',
               phone='+1 (202) 555-0142',emailUpdates=True,smsUpdates=True)


@pytest.fixture
def config(tmp_path, monkeypatch):
    catalog = tmp_path / 'catalog.json'
    catalog.write_text(json.dumps([dict(id='house', name='Home'),dict(id='other',name='Another')]))
    key = tmp_path / 'private'
    key.write_bytes(secrets.token_bytes(32))
    key.chmod(0o600)
    db = tmp_path / 'test.sqlite'
    generation = '0x' + 'ef' * 32
    for k, value in dict(GENERATION=generation, DB=db, CATALOG=catalog, ALIAS_MODE='journal',
                         SESSION_MODE='loopback', PROFILE_KEY_FILE=key).items():
        monkeypatch.setenv('COMMUNITY_'+k, str(value))
    session = dict(schema='solslot.current-customer-session.v1', network='mainnet', generationId=generation,
                   authType='evm', owner='0x'+'ac'*20,
                   vault=dict(network='mainnet', generationId=generation, vaultLauncherId=VAULT))

    async def current(url, headers):
        assert list(headers) == ['Cookie'] and url.endswith('/customer/registration/session')
        now = int(time.time())
        return dict(session,checkedAt=now,sessionExpiresAt=now+120)
    monkeypatch.setattr('identity._read', current)
    return session, db, key


def client():
    api = TestClient(application(),base_url=SITE,headers=HEADERS)
    api.cookies.set(VAULT_COOKIE,'synthetic.example.session')
    return api


def read(api):
    result = api.post(PROFILE,json=READ)
    assert result.status_code == 200 and 'no-store' in result.headers['cache-control']
    return result.json()


def save(api, fields, token=None, status=200, publish=True):
    if token is None:
        token = read(api)['token']
    result = api.post(PROFILE,json=dict(READ,action='save',profile=fields,publishName=publish),
                      headers={'x-community-session':token})
    assert result.status_code == status and 'no-store' in result.headers['cache-control']
    return result.json()


def test_persistence_switch_and_clear(config):
    session, db, _ = config
    with client() as api:
        assert read(api)['profile'] == EMPTY
        saved = save(api,DETAILS)
        assert saved['profile'] == dict(DETAILS,fullName='Example Member',email='sample@example.org',phone='+12025550142')
        previous = session['owner']
        session['owner'] = '0x'+'ad'*20
        assert read(api)['profile'] == EMPTY
        save(api,DETAILS,saved['token'],409)
        session['owner'] = previous
        session['vault']['vaultLauncherId'] = '0x'+'ae'*32
        assert api.post(PROFILE,json=READ).status_code == 403
        assert api.post(PROFILE,json=dict(READ, expectedVault=session['vault']['vaultLauncherId'])).json()['profile'] == EMPTY
        session['vault']['vaultLauncherId'] = VAULT
    with client() as api:
        assert read(api)['profile'] == saved['profile']
        with sqlite3.connect(db) as c:
            assert c.execute('SELECT COUNT(*) FROM vault_profiles').fetchone()[0] == 1
            assert c.execute('SELECT COUNT(*) FROM audit').fetchone()[0] == 0
        for file in db.parent.glob('test.sqlite*'):
            data = file.read_bytes()
            for field in ['Example Member','Cedar Finch','sample@example.org','+12025550142',VAULT,previous]:
                assert field.encode() not in data
        save(api,EMPTY)
        assert read(api)['profile'] == EMPTY
        assert 'displayName' not in api.get(MEMBER).json()


def test_private_values_never_become_public_and_author_is_checked(config):
    with client() as api:
        who = api.get(MEMBER).json()
        headers = {'x-community-session':who['token']}
        post = dict(action='question',body='Is work underway?',updateId=None)
        first = api.post(MEMBER,json=post,headers=headers).json()['posts'][0]
        assert first['author'] == who['viewer']
        save(api,DETAILS)
        member = api.get(MEMBER).json()
        assert member == dict(who,displayName=DETAILS['displayName'])
        assert api.get(MEMBERS+'/other').json()['viewer'] != who['viewer']
        assert api.post(MEMBER,json=dict(post,displayName='Impostor'),headers=headers).status_code == 409
        assert api.post(MEMBER,json=dict(post,fullName='Leak'),headers=headers).status_code == 422
        for request in (post,dict(action='reply',postId=first['id'],body='Following up.')):
            r = api.post(MEMBER,json=dict(request,displayName=member['displayName']),headers=headers)
            assert r.json()['posts'][0]['author'] == 'Cedar Finch · '+who['viewer']
        save(api,dict(DETAILS,displayName=''))
        assert api.post(MEMBER,json=dict(post,displayName='Cedar Finch'),headers=headers).status_code == 409
        assert api.post(MEMBER,json=post,headers=headers).json()['posts'][0]['author'] == who['viewer']
        api.cookies.clear()
        feed = api.get(PUBLIC+'/house').json()
        assert [p['author'] for p in feed['posts']] == [who['viewer'],'Cedar Finch · '+who['viewer'],
                                                       'Cedar Finch · '+who['viewer'],who['viewer']]
        for field in ['Example Member','sample@example.org','+12025550142','emailUpdates','smsUpdates',VAULT]:
            assert field not in str([feed, member])
        assert api.post(PROFILE,json=READ).status_code == 401
        assert api.get(MEMBER).json() == {'viewer':None}
        assert api.get(DESK+'/house').status_code == 401


@pytest.mark.parametrize('change',[
    dict(fullName='bad\nline'),dict(fullName='a'*101),dict(displayName='Team Support'),
    dict(displayName='Solslot team'),dict(displayName='test@example.org'),dict(displayName='2025550142'),
    dict(displayName='<script>'),dict(displayName='Vault AAAAAAAA'),dict(displayName='hi\u202e'),
    dict(displayName=' ' + 'x'*32),dict(phone='2025550142'),dict(phone='+123'),
    dict(email='invalid'),dict(email=''),dict(phone=''),dict(emailUpdates=1),dict(smsUpdates='false'),
    dict(owner=VAULT),dict(verified=True),dict(phone=None)])
def test_validation_and_no_echo(config, change):
    with client() as api:
        assert set(save(api,dict(DETAILS,**change),status=422)) == {'detail'}
        assert read(api)['profile'] == EMPTY


def test_conflicting_saves_channel_choices_and_tokens(config):
    with client() as api:
        old = read(api)['token']
        first = save(api,dict(DETAILS,smsUpdates=False),old)
        assert first['profile']['emailUpdates'] and not first['profile']['smsUpdates']
        save(api,DETAILS,old,409)
        save(api,DETAILS,api.get(MEMBER).json()['token'],409)
        save(api,DETAILS,'',409)
        assert read(api) == first
        second = save(api,dict(DETAILS,emailUpdates=False))
        assert second['profile']['smsUpdates'] and not second['profile']['emailUpdates']
        assert api.post(MEMBER,json=dict(action='rate',stars=3),
                        headers={'x-community-session':second['token']}).status_code == 403


def test_public_name_requires_separate_confirmation(config):
    with client() as api:
        assert save(api,DETAILS,status=422,publish=False)['detail'] == 'displayName'
        save(api,DETAILS,status=422,publish=1)
        assert read(api)['profile'] == EMPTY
        save(api,DETAILS)
        save(api,dict(DETAILS,fullName='Another Name'),publish=False)
        save(api,dict(DETAILS,displayName='Cedar'),status=422,publish=False)
        save(api,dict(DETAILS,displayName=''),publish=False)
        assert 'displayName' not in api.get(MEMBER).json()


def test_same_origin_and_private_boundary(config):
    with client() as api:
        for k,v in [('Origin','https://example.org'),('Sec-Fetch-Site','cross-site'),('Content-Type','text/plain')]:
            assert api.post(PROFILE,json=READ,headers={k:v}).status_code == 403
        assert api.post(PROFILE,json=dict(READ,owner='other')).status_code == 422
        assert api.post(PROFILE,json=dict(READ,junk='a'*4500)).status_code == 413
        assert api.get(PROFILE).status_code == 405
        assert api.get(PUBLIC+'/account/profile').status_code == 404


def test_disabled_key_mismatch_and_tamper(config, monkeypatch):
    _, db, key = config
    with client() as api:
        save(api,DETAILS)
        with sqlite3.connect(db) as c:
            c.execute('UPDATE vault_profiles SET contact=byline')
        assert api.post(PROFILE,json=READ).status_code == 503
    key.write_bytes(secrets.token_bytes(32))
    with pytest.raises(ValueError,match='key mismatch'):
        application()
    key.chmod(0o644)
    with pytest.raises(RuntimeError,match='private'):
        application()
    monkeypatch.delenv('COMMUNITY_PROFILE_KEY_FILE')
    with client() as api:
        assert api.post(PROFILE,json=READ).status_code == 503
        assert 'displayName' not in api.get(MEMBER).json()
