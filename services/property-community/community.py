"""Separate, opt-in read/discussion service. No wallet, settlement or protocol writes."""
from __future__ import annotations
import asyncio
from contextlib import contextmanager
from datetime import date,datetime,timezone
from hashlib import sha256
import hmac
import json
import re
import sqlite3
import time
from pathlib import Path
from uuid import uuid4
from fastapi import FastAPI,Request,HTTPException
from fastapi.responses import JSONResponse,StreamingResponse,Response
if __package__:
    from . import pages
    from .aliases import Aliases
else:
    import pages
    from aliases import Aliases

SLUG = re.compile(r'[a-z0-9]+(?:-[a-z0-9]+)*')
MEMBERS = '/protocol-api/mainnet/customer/community'
PUBLIC = '/property-community'
DESK = '/desk-community'
def reject(code=422, detail='Invalid request.'):
    raise HTTPException(code, detail)

def string(s,limit):
    if not isinstance(s,str) or not s.strip() or len(s)>limit or re.search(r'[\x00-\x09\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069\ud800-\udfff]',s):
        reject()
    return s.strip()

def check(value,keys):
    if type(value) is not dict or set(value)!=set(keys.split()): reject()

def listing_details(value,template=None):
    # Reviewed labels also identify the matching photos and fact slots on the public page.
    check(value,'status summary facts scope')
    result=dict(status=string(value['status'],80),summary=string(value['summary'],1200))
    for group,label,field,limit in (('facts','label','value',140),('scope','title','detail',600)):
        rows=value[group]
        if type(rows) is not list or len(rows)>12:reject()
        result[group]=[]
        for row in rows:
            check(row,label+' '+field)
            result[group].append({label:string(row[label],100),field:string(row[field],limit)})
        if template and [r[label] for r in result[group]]!=[r[label] for r in template[group]]:reject()
    return result

def valid_entry(entry,seed=False):
    if not isinstance(entry,dict):reject()
    check(entry,'title date detail status'+(' id' if 'id' in entry else ''))
    if 'id' in entry and (not isinstance(entry['id'],str) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,80}',entry['id'])):reject()
    if entry['status'] not in ('completed','in-progress','upcoming'):reject()
    d=entry['date']
    if not (seed and d=='Next' and entry['status']=='upcoming'):
        try:
            if date.fromisoformat(d).isoformat()!=d:reject()
        except (ValueError,TypeError):reject()
    return {**entry,'title':string(entry['title'],100),'detail':string(entry['detail'],1500)}

def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

class Store:
    def __init__(self,path,catalog,key,asset_root=None,*,alias_mode='key-file',generation=None):
        self.path=path
        self.profiles=None
        self.asset_root=Path(asset_root).resolve() if asset_root is not None else None
        if self.asset_root is not None and not self.asset_root.is_dir():
            raise ValueError('The configured static properties directory is missing')
        self.catalog={row['id']:row['name'] for row in catalog}
        if not catalog or len(catalog)!=len(self.catalog) or any(not SLUG.fullmatch(k) or len(k)>100 or k=='projects' for k in self.catalog):
            raise ValueError('Expected distinct approved property slugs')
        self.details={r['id']:listing_details(r['details']) for r in catalog if 'details' in r}
        self.aliases=Aliases(self,key,alias_mode,generation)
        with self.tx() as c:
            c.executescript('''
              PRAGMA journal_mode=WAL;
              CREATE TABLE IF NOT EXISTS projects (slug TEXT PRIMARY KEY,rev INTEGER DEFAULT 0,news INTEGER DEFAULT 0);
              CREATE TABLE IF NOT EXISTS updates (slug TEXT,id TEXT,version INTEGER,payload TEXT,PRIMARY KEY(slug,id));
              CREATE TABLE IF NOT EXISTS comments (slug TEXT,id TEXT PRIMARY KEY,author TEXT,kind TEXT,body TEXT,parent TEXT,entry TEXT,created TEXT,hidden INTEGER DEFAULT 0);
              CREATE INDEX IF NOT EXISTS by_property ON comments(slug,parent);
              CREATE TABLE IF NOT EXISTS reports (slug TEXT,id TEXT,actor TEXT,PRIMARY KEY(slug,id,actor));
              CREATE TABLE IF NOT EXISTS ratings (slug TEXT,actor TEXT,stars INTEGER,PRIMARY KEY(slug,actor));
              CREATE TABLE IF NOT EXISTS audit (slug TEXT,rev INTEGER,at TEXT,actor TEXT,action TEXT,subject TEXT,payload TEXT,PRIMARY KEY(slug,rev));
              CREATE TABLE IF NOT EXISTS limits (actor TEXT PRIMARY KEY,start INTEGER,count INTEGER);
              CREATE TABLE IF NOT EXISTS preview_pages (
                slug TEXT PRIMARY KEY, creator TEXT NOT NULL, name TEXT NOT NULL, draft TEXT, published TEXT,
                published_at TEXT, public_rev INTEGER NOT NULL DEFAULT 0);
              CREATE TABLE IF NOT EXISTS preview_images (
                slug TEXT, digest TEXT, content BLOB NOT NULL, published INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(slug,digest));
            ''')
            c.execute("BEGIN IMMEDIATE")
            for item in catalog:
                slug=item['id']
                if c.execute('SELECT 1 FROM preview_pages WHERE slug=?',(slug,)).fetchone():
                    raise ValueError('A catalog entry conflicts with a dynamic property')
                c.execute('INSERT OR IGNORE INTO projects(slug) VALUES(?)',(slug,))
                seen=set()
                for entry in item.get('entries',[]):
                    if not isinstance(entry,dict) or not isinstance(entry.get('id'),str) or not entry['id'] or entry['id'] in seen:
                        raise ValueError('Expected distinct update ids')
                    seen.add(entry['id'])
                    row=valid_entry(entry,True)
                    c.execute('INSERT OR IGNORE INTO updates VALUES(?,?,0,?)',(slug,row['id'],json.dumps(row)))

    @contextmanager
    def tx(self,write=False):
        c=sqlite3.connect(self.path,timeout=4)
        c.row_factory=sqlite3.Row
        try:
            with c:
                c.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
                yield c
        finally:c.close()

    def digest(self,*args):
        return self.aliases.digest(*args)

    def _creator(self,slug,admin):
        return self.digest('page-creator',slug,admin)

    def _owns(self,row,admin):
        return bool(admin and hmac.compare_digest(row['creator'],self._creator(row['slug'],admin)))

    def _page(self,c,slug,admin=None):
        if slug in self.catalog:
            return None
        page=c.execute('SELECT * FROM preview_pages WHERE slug=?',(slug,)).fetchone()
        if not page or (not page['published'] and not self._owns(page,admin)):
            reject(404,'Property unavailable.')
        return page

    def projects(self,admin):
        admin=self.aliases.actor('admin',admin)
        rows=[dict(id=k,name=v,publicUrl='/beta/'+k) for k,v in self.catalog.items()]
        with self.tx() as c:
            for row in c.execute('SELECT slug,creator,name,published_at FROM preview_pages ORDER BY rowid'):
                if self._owns(row,admin):
                    item=dict(id=row['slug'],name=row['name'])
                    if row['published_at']:item['publicUrl']='/properties/'+row['slug']
                    rows.append(item)
        return {'projects':rows}

    def _validate_save(self,c,slug,admin,revision):
        if not admin:reject(403)
        if slug in self.catalog:
            reject(409,'This ID belongs to a reviewed listing.')
        existing=c.execute('SELECT rev FROM projects WHERE slug=?',(slug,)).fetchone()
        if existing:
            row=c.execute('SELECT creator,slug FROM preview_pages WHERE slug=?',(slug,)).fetchone()
            if not row:reject(409,'This property ID is reserved.')
            if not self._owns(row,admin):reject(403,'Only the creating administrator can edit this page.')
            if existing['rev']!=revision:reject(409,'Reload the latest version before editing.')
        elif revision is not None:
            reject(404,'Property unavailable.')

    def save_page(self,admin,data):
        raw_admin=admin
        admin=self.aliases.actor('admin',admin)
        slug=pages.validate_envelope(data)
        revision=data['revision']
        with self.tx() as c:
            self._validate_save(c,slug,admin,revision)
        # Avoid holding a write lock during potentially expensive image decoding.
        profile,images,references=pages.prepare(slug,data['profile'],self.asset_root)
        content=json.dumps(profile)
        with self.tx(True) as c:
            self._validate_save(c,slug,admin,revision)
            if revision is None:
                c.execute('INSERT INTO projects(slug) VALUES(?)',(slug,))
                c.execute('INSERT INTO preview_pages(slug,creator,name) VALUES(?,?,?)',
                          (slug,self._creator(slug,admin),profile['name']))
            for digest,blob in images.items():
                c.execute('INSERT OR IGNORE INTO preview_images(slug,digest,content) VALUES(?,?,?)',(slug,digest,blob))
            for digest in references:
                if not c.execute('SELECT 1 FROM preview_images WHERE slug=? AND digest=?',(slug,digest)).fetchone():
                    reject(422,'Choose an image belonging to this property.')
                if data['publish']:
                    c.execute('UPDATE preview_images SET published=1 WHERE slug=? AND digest=?',(slug,digest))
            rev=(revision or 0)+1
            now=timestamp()
            if data['publish']:
                c.execute('''UPDATE preview_pages SET name=?,draft=NULL,published=?,published_at=?,public_rev=?
                             WHERE slug=?''',(profile['name'],content,now,rev,slug))
            else:
                c.execute('UPDATE preview_pages SET name=?,draft=? WHERE slug=?',(profile['name'],content,slug))
            c.execute('UPDATE projects SET rev=? WHERE slug=?',(rev,slug))
            # The audit stores only normalized metadata and references, never upload payloads.
            c.execute('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',
                      (slug,rev,now,self.digest('desk',slug,admin),'savePage',slug,
                       json.dumps({**data,'profile':profile})))
        return self.state(slug,raw_admin)

    def published(self,slug):
        with self.tx() as c:
            page=self._page(c,slug)
            if not page:reject(404,'Property unavailable.')
            return pages.public_profile(slug,json.loads(page['published']),page['published_at'])

    def image(self,slug,digest,admin=None):
        if not re.fullmatch('[0-9a-f]{64}',digest):reject(404)
        admin=self.aliases.actor('admin',admin)
        with self.tx() as c:
            page=self._page(c,slug,admin)
            if not page or (admin and not self._owns(page,admin)):reject(404)
            image=c.execute('SELECT content FROM preview_images WHERE slug=? AND digest=? AND (published=1 OR ?)',
                            (slug,digest,bool(admin))).fetchone()
            if not image:reject(404)
            return image['content']

    def revision(self,slug):
        with self.tx() as c:
            page=self._page(c,slug)
            if page:return page['public_rev']
            return c.execute('SELECT rev FROM projects WHERE slug=?',(slug,)).fetchone()[0]

    def state(self,slug,admin=None):
        admin=self.aliases.actor('admin',admin)
        with self.tx() as c:
            page=self._page(c,slug,admin)
            rev,news=c.execute('SELECT rev,news FROM projects WHERE slug=?',(slug,)).fetchone()
            if page and not admin:rev=page['public_rev']
            entries=[json.loads(row[0]) for row in c.execute('SELECT payload FROM updates WHERE slug=? ORDER BY version DESC,rowid DESC',(slug,))]
            rating=c.execute('SELECT COUNT(*), AVG(stars) FROM ratings WHERE slug=?',(slug,)).fetchone()
            rows=c.execute("""SELECT m.*,EXISTS(SELECT 1 FROM reports r WHERE r.slug=m.slug AND r.id=m.id) reported
                FROM comments m WHERE m.slug=? ORDER BY m.rowid DESC""",(slug,)).fetchall()
            visible={r['id'] for r in rows if not r['hidden'] and not r['parent']}
            posts=[]
            for r in rows:
                if not admin and (r['hidden'] or (r['parent'] and r['parent'] not in visible)): continue
                post=dict(id=r['id'],author=r['author'],kind=r['kind'],body=r['body'],parentId=r['parent'],
                          updateId=r['entry'],created=r['created'])
                if admin:post.update(reported=bool(r['reported']),hidden=bool(r['hidden']))
                posts.append(post)
            state=dict(project=slug,revision=rev,news=news,entries=entries,posts=posts,
                rating=dict(count=rating[0],average=round(rating[1],1) if rating[0] else None))
            if slug in self.details:
                # The journal already serializes writes by property and revision.
                latest=c.execute("SELECT at,payload FROM audit WHERE slug=? AND action='editDetails' ORDER BY rev DESC LIMIT 1",(slug,)).fetchone()
                if latest:
                    saved=json.loads(latest['payload'])['details']
                    state['details']=saved
                    state['detailsUpdated']=latest['at']
                elif admin:
                    state['details']=self.details[slug]
            if page and page['published']:
                public=pages.public_profile(slug,json.loads(page['published']),page['published_at'])
                canonical=json.dumps(public,sort_keys=True,separators=(',',':'),ensure_ascii=False)
                state['profileVersion']=sha256(canonical.encode()).hexdigest()
            if page and self._owns(page,admin):
                state['page']=dict(profile=json.loads(page['draft'] or page['published']),
                                   published=bool(page['published']),draft=bool(page['draft']))
            return state

    def viewer(self,slug,vault,account=None):
        self.revision(slug)
        if not vault:return {'viewer':None}
        actor=self.digest('member',slug,self.aliases.actor('member',vault))
        with self.tx() as c:
            row=c.execute('SELECT stars FROM ratings WHERE slug=? AND actor=?',(slug,actor)).fetchone()
            label=self.profiles.byline(c,account) if self.profiles and account else ''
        return dict(**({'displayName':label} if label else {}),viewer='Vault '+actor[:8].upper(),stars=row[0] if row else 0,
                    token=self.digest('action',slug,vault,int(time.time())//1800))

    def change(self,slug,subject,req,admin=False,*,account=None):
        if not isinstance(req,dict):reject()
        action=req.get('action')
        raw_subject=subject
        subject=self.aliases.actor('admin' if admin else 'member',subject)
        key=self.digest('desk' if admin else 'member',slug,subject)
        author='Solslot team' if admin else 'Vault '+key[:8].upper()
        with self.tx(True) as c:
            page=self._page(c,slug,subject if admin else None)
            prev=c.execute('SELECT rev FROM projects WHERE slug=?',(slug,)).fetchone()[0]
            rev=prev+1
            target=''
            if admin:
                if page and action not in ('hide','restore') and not self._owns(page,subject):
                    reject(403,'Only the creating administrator can post to this property.')
                if type(req.get('revision')) is not int or req['revision']!=prev:reject(409,'Reload before making another change.')
                if action not in ('publish','hide','restore','reply','editDetails'): reject()
            else:
                if action not in ('question','feedback','reply','rate','report'):reject()
                if 'displayName' in req:
                    if action not in ('question','feedback','reply') or not self.profiles or not account:
                        reject(409,'Refresh your discussion name.')
                    label=self.profiles.byline(c,account)
                    if not label or label!=req['displayName']:reject(409,'Refresh your discussion name.')
                    author=label+' · '+author
                    req={k:v for k,v in req.items() if k!='displayName'}
                now=int(time.time())
                quota=self.digest('quota',subject)
                c.execute('DELETE FROM limits WHERE start<=?',(now-60,))
                c.execute('INSERT INTO limits VALUES(?,?,1) ON CONFLICT(actor) DO UPDATE SET count=count+1',(quota,now))
                if c.execute('SELECT count FROM limits WHERE actor=?',(quota,)).fetchone()[0]>12:reject(429,'Please wait a minute before posting again.')
            if action=='editDetails':
                if not admin or slug not in self.details or page:reject(403)
                check(req,'action revision details')
                req={**req,'details':listing_details(req['details'],self.details[slug])}
                target=slug
            elif action=='publish':
                check(req,'action revision entry')
                e=valid_entry(req['entry'])
                target=e.get('id') or uuid4().hex
                if 'id' in e and not c.execute('SELECT 1 FROM updates WHERE slug=? AND id=?',(slug,target)).fetchone(): reject(404)
                e['id']=target
                c.execute('INSERT OR REPLACE INTO updates VALUES(?,?,?,?)',(slug,target,rev,json.dumps(e)))
                c.execute('UPDATE projects SET news=? WHERE slug=?',(rev,slug))
            elif action=='rate':
                check(req,'action stars')
                n=req['stars']
                if type(n) is not int or not 0<=n<=5:reject()
                if n:c.execute('INSERT OR REPLACE INTO ratings VALUES(?,?,?)',(slug,key,n))
                else:c.execute('DELETE FROM ratings WHERE slug=? AND actor=?',(slug,key))
            else:
                parent=None
                entry=None
                if action in ('reply','report','hide','restore'):
                    check(req,'action postId'+(' revision' if admin else '')+(' body' if action=='reply' else ''))
                    target=string(req['postId'],80)
                    row=c.execute('SELECT * FROM comments WHERE slug=? AND id=?',(slug,target)).fetchone()
                    if not row or (not admin and row['hidden']):reject(404)
                    if not admin and row['parent'] and not c.execute('SELECT 1 FROM comments WHERE slug=? AND id=? AND hidden=0',(slug,row['parent'])).fetchone():
                        reject(404)
                    if action=='reply':
                        if row['hidden'] or row['parent']:reject(409,'This thread is unavailable.')
                        parent=target
                        entry=row['entry']
                    elif action=='report':
                        c.execute('INSERT OR IGNORE INTO reports VALUES(?,?,?)',(slug,target,key))
                    else:
                        c.execute('UPDATE comments SET hidden=? WHERE slug=? AND id=?',(action=='hide',slug,target))
                else:
                    check(req,'action body updateId')
                    entry=req['updateId']
                    if entry is not None:
                        entry=string(entry,80)
                        if not c.execute('SELECT 1 FROM updates WHERE slug=? AND id=?',(slug,entry)).fetchone():reject(404)
                if action in ('question','feedback','reply'):
                    body=string(req['body'],800)
                    target=uuid4().hex
                    c.execute('INSERT INTO comments(slug,id,author,kind,body,parent,entry,created) VALUES(?,?,?,?,?,?,?,?)',
                        (slug,target,author,'official' if admin else action,body,parent,entry,timestamp()))
            c.execute('UPDATE projects SET rev=? WHERE slug=?',(rev,slug))
            if page and page['published']:
                c.execute('UPDATE preview_pages SET public_rev=? WHERE slug=?',(rev,slug))
            if admin:
                c.execute('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',(slug,rev,timestamp(),key,action,target,json.dumps(req)))
        return self.state(slug,raw_subject if admin else None)

async def read_body(request,origin,limit=12288):
    if (request.headers.get('origin')!=origin or request.headers.get('sec-fetch-site','same-origin')!='same-origin'
        or request.headers.get('content-type','').split(';')[0].strip().lower()!='application/json'):reject(403)
    raw=bytearray()
    async for chunk in request.stream():
        if len(raw)+len(chunk)>limit:reject(413)
        raw.extend(chunk)
    def distinct(fields):
        if len(fields)!=len(dict(fields)):reject(400)
        return dict(fields)
    try:return json.loads(raw,object_pairs_hook=distinct)
    except (ValueError,UnicodeError,RecursionError):reject()

def create(store,auth,origin='https://solslot.com'):
    app=FastAPI(docs_url=None,openapi_url=None,redoc_url=None)
    @app.middleware("http")
    async def restrict(request,call_next):
        if any(len(request.headers.getlist(key))>1 for key in
               ('host','origin','content-type','sec-fetch-site','x-community-session','authorization','cookie')):
            return JSONResponse({'detail':'Ambiguous request.'},403)
        if (request.headers.get('host')!=origin.split('://')[1] or
            request.headers.get('sec-fetch-site','same-origin') not in ('same-origin','none') or
            request.headers.get('origin',origin)!=origin):
            return JSONResponse({'detail':'Same origin only.'},403)
        r=await call_next(request)
        if 'Cache-Control' not in r.headers:r.headers['Cache-Control']='private, no-store'
        r.headers['X-Content-Type-Options']='nosniff'
        return r

    @app.get(PUBLIC+'/{slug}')
    def view(slug:str):return store.state(slug)

    @app.get(PUBLIC+'/pages/{slug}')
    def published(slug:str):return store.published(slug)

    @app.get(PUBLIC+'/media/{slug}/{digest}.webp')
    def image(slug:str,digest:str):
        return Response(store.image(slug,digest),media_type='image/webp',
                        headers={'Cache-Control':'public, max-age=31536000, immutable','ETag':'"'+digest+'"'})

    @app.get('/protocol-api/public/project-progress/{slug}')
    def legacy(slug:str):
        s=store.state(slug)
        return dict(entries=s['entries'],revision=s['news'])

    @app.get(PUBLIC+'/{slug}/events')
    async def events(slug:str,request:Request):
        store.revision(slug)
        async def stream():
            last=None
            i=0
            while not await request.is_disconnected():
                rev=await asyncio.to_thread(store.revision,slug)
                if rev!=last:
                    yield f'id: {rev}\ndata: {rev}\n\n'
                    last=rev
                elif i%15==0:yield ': heartbeat\n\n'
                await asyncio.sleep(1)
                i+=1
        return StreamingResponse(stream(),media_type='text/event-stream',headers={'X-Accel-Buffering':'no'})

    @app.post(MEMBERS+'/account/profile')
    async def profile(request:Request):
        if store.profiles is None:reject(503,'Profile unavailable.')
        data=await read_body(request,origin,4096)
        if not isinstance(data,dict):reject()
        account=await auth.account(request)
        if not account:reject(401,'Sign in to your vault.')
        return await asyncio.to_thread(store.profiles.access,account,data,
                                       request.headers.get('x-community-session',''))

    async def member(request):
        if store.profiles is None:
            return await auth.vault(request),None
        account=await auth.account(request)
        return (account[1] if account else None),account

    @app.get(MEMBERS+'/{slug}')
    async def viewer(slug:str,request:Request):
        store.revision(slug)
        vault,account=await member(request)
        return await asyncio.to_thread(store.viewer,slug,vault,account)

    @app.post(MEMBERS+'/{slug}')
    async def contribute(slug:str,request:Request):
        data=await read_body(request,origin)
        store.revision(slug)
        vault,account=await member(request)
        if not vault:reject(401,'Connect your vault to post.')
        token=request.headers.get('x-community-session','')
        if not re.fullmatch('[0-9a-f]{64}',token) or not any(hmac.compare_digest(token,store.digest('action',slug,vault,(int(time.time())//1800)-age)) for age in (0,1)):
            reject(403,'Your session changed. Refresh and check your vault.')
        return await asyncio.to_thread(store.change,slug,vault,data,account=account)

    @app.get(DESK+'/projects')
    async def projects(request:Request):
        seat=await auth.admin(request)
        if not seat:reject(403)
        return await asyncio.to_thread(store.projects,seat)

    @app.post(DESK+'/projects')
    async def save_page(request:Request):
        seat=await auth.admin(request)
        if not seat:reject(403)
        data=await read_body(request,origin,pages.MAX_BODY)
        return await asyncio.to_thread(store.save_page,seat,data)

    @app.get(DESK+'/media/{slug}/{digest}.webp')
    async def private_image(slug:str,digest:str,request:Request):
        seat=await auth.admin(request)
        if not seat:reject(403)
        return Response(await asyncio.to_thread(store.image,slug,digest,seat),media_type='image/webp')

    @app.get(DESK+'/{slug}')
    async def admin_view(slug:str,request:Request):
        seat=await auth.admin(request)
        if not seat:reject(403)
        return await asyncio.to_thread(store.state,slug,seat)

    @app.post(DESK+'/{slug}')
    async def admin_change(slug:str,request:Request):
        data=await read_body(request,origin)
        seat=await auth.admin(request)
        if not seat:reject(403)
        return await asyncio.to_thread(store.change,slug,seat,data,True)
    return app
