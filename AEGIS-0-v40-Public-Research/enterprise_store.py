"""Offline synthetic-only persistent policy reference. NOT an authentication service."""
import sqlite3, time, json, hashlib, secrets, contextlib
from pathlib import Path
from enterprise_lab import IDENTITIES, RECORDS, Denied, verify_audit

SCHEMA = '''
CREATE TABLE IF NOT EXISTS meta (id INTEGER PRIMARY KEY CHECK(id=1), last INTEGER NOT NULL);
INSERT OR IGNORE INTO meta VALUES(1,0);
CREATE TABLE IF NOT EXISTS revoked (actor TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, actor TEXT NOT NULL, tenant TEXT NOT NULL, ids TEXT NOT NULL, expiry INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0 CHECK(used IN (0,1)));
CREATE TABLE IF NOT EXISTS votes (req TEXT NOT NULL REFERENCES requests(id), actor TEXT NOT NULL, PRIMARY KEY(req,actor));
CREATE TABLE IF NOT EXISTS usage (actor TEXT NOT NULL, tenant TEXT NOT NULL, ts INTEGER NOT NULL, count INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS usage_time ON usage(ts);
CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, body TEXT NOT NULL);
'''

class Store:
    def __init__(self, path, clock=time.time):
        self.path=Path(path); self.clock=clock
        # Only a trusted, private local directory is supported. No network interface.
        with contextlib.closing(self._connect()) as c:
            c.executescript(SCHEMA)
    def _connect(self):
        c=sqlite3.connect(self.path, timeout=5, isolation_level=None)
        c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA synchronous=FULL'); return c
    @contextlib.contextmanager
    def _tx(self):
        with contextlib.closing(self._connect()) as c:
            c.execute('BEGIN IMMEDIATE')
            try:
                yield c
                c.commit()
            except BaseException:
                c.rollback(); raise
    def _now(self,c):
        raw=self.clock()
        if type(raw) not in (float,int) or not 0<=raw<2**53: raise Denied('clock invalid')
        n=int(raw)
        if n<c.execute('SELECT last FROM meta WHERE id=1').fetchone()[0]: raise Denied('clock rollback')
        c.execute('UPDATE meta SET last=? WHERE id=1',(n,)); return n
    def _log(self,c,actor,action,result,reason,count=0):
        row=c.execute('SELECT seq,body FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
        seq,prev=(row[0]+1,json.loads(row[1])['hash']) if row else (1,'0'*64)
        body=dict(seq=seq,prev=prev,actor=actor if type(actor) is str and actor in IDENTITIES else 'unknown',action=action,result=result,reason=reason,count=count)
        body['hash']=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        c.execute('INSERT INTO audit VALUES(?,?)',(seq,json.dumps(body,sort_keys=True)))
    def _resolve_actor(self,c,credential,now,action):
        return credential
    def _run(self, actor, action, fn):
        denied=None; result=None; logged_actor="unknown"
        with self._tx() as c:
            try: now=self._now(c)
            except Denied as exc: denied=exc
            if denied is None:
                c.execute('SAVEPOINT operation')
                try:
                    logged_actor=self._resolve_actor(c,actor,now,action)
                    result=fn(c,now,logged_actor)
                except Denied as exc:
                    denied=exc; c.execute('ROLLBACK TO operation')
                c.execute('RELEASE operation')
            self._log(c,logged_actor,action,'deny' if denied else 'allow',str(denied) if denied else 'authorized',len(result) if isinstance(result,list) else 0)
        if denied: raise denied
        return result
    def _identity(self,c,actor,role=None):
        ident=IDENTITIES.get(actor) if type(actor) is str else None
        if not ident or not ident.mfa or not ident.managed or (role and ident.role!=role) or c.execute('SELECT 1 FROM revoked WHERE actor=?',(actor,)).fetchone(): raise Denied('identity denied')
        return ident
    def _scope(self,c,actor,tenant,ids,role):
        ident=self._identity(c,actor,role)
        if type(tenant) is not str or tenant!=ident.tenant: raise Denied('scope denied')
        if type(ids) not in (tuple,list) or not 1<=len(ids)<=5 or any(type(i) is not str or len(i)>3 or i not in RECORDS[tenant] for i in ids) or len(set(ids))!=len(ids): raise Denied('invalid records')
        return tuple(sorted(ids))
    def _charge(self,c,actor,tenant,n,now):
        c.execute('DELETE FROM usage WHERE ts<=?',(now-60,))
        user=c.execute('SELECT coalesce(sum(count),0) FROM usage WHERE actor=?',(actor,)).fetchone()[0]
        org=c.execute('SELECT coalesce(sum(count),0) FROM usage WHERE tenant=?',(tenant,)).fetchone()[0]
        if user+n>5 or org+n>10: raise Denied('budget exceeded')
        c.execute('INSERT INTO usage VALUES(?,?,?,?)',(actor,tenant,now,n))
    def read(self,actor,tenant,ids):
        def op(c,n,actor):
            selected=self._scope(c,actor,tenant,ids,'reader'); self._charge(c,actor,tenant,len(selected),n)
            return [{'id':i,'status':RECORDS[tenant][i]['status']} for i in selected]
        return self._run(actor,'read',op)
    def prepare(self,actor,tenant,ids):
        def op(c,n,actor):
            selected=self._scope(c,actor,tenant,ids,'exporter'); rid=secrets.token_hex(16)
            c.execute('INSERT INTO requests(id,actor,tenant,ids,expiry) VALUES(?,?,?,?,?)',(rid,actor,tenant,json.dumps(selected),n+60)); return rid
        return self._run(actor,'prepare',op)
    def _request(self,c,rid,n):
        if type(rid) is not str or len(rid)!=32: raise Denied('invalid request')
        row=c.execute('SELECT actor,tenant,ids,expiry,used FROM requests WHERE id=?',(rid,)).fetchone()
        if not row or row[3]<=n or row[4]: raise Denied('request unavailable')
        self._scope(c,row[0],row[1],json.loads(row[2]),'exporter'); return row
    def approve(self,actor,rid):
        def op(c,n,actor):
            a=self._identity(c,actor,'approver'); row=self._request(c,rid,n)
            if a.tenant!=row[1] or actor==row[0]: raise Denied('approval scope denied')
            c.execute('INSERT OR IGNORE INTO votes VALUES(?,?)',(rid,actor))
        return self._run(actor,'approve',op)
    def export(self,actor,rid):
        def op(c,n,actor):
            row=self._request(c,rid,n)
            if type(actor) is not str or actor!=row[0]: raise Denied('request owner denied')
            approved=0
            for (v,) in c.execute('SELECT actor FROM votes WHERE req=?',(rid,)):
                try: a=self._identity(c,v,'approver')
                except Denied: continue
                if a.tenant==row[1] and v!=actor: approved+=1
            if approved<2: raise Denied('two approvals required')
            ids=json.loads(row[2]); self._charge(c,actor,row[1],len(ids),n)
            c.execute('UPDATE requests SET used=1 WHERE id=?',(rid,))
            return [dict(RECORDS[row[1]][i]) for i in ids]
        return self._run(actor,'export',op)
    def fixture_revoke(self,actor):
        """Trusted test operator only; not a remotely callable administrator API."""
        def op(c,n,actor):
            if type(actor) is not str or actor not in IDENTITIES: raise Denied('unknown identity')
            c.execute('INSERT OR IGNORE INTO revoked VALUES(?)',(actor,))
        return self._run(actor,'fixture_revoke',op)
    def audit(self):
        with contextlib.closing(self._connect()) as c: return [json.loads(r[0]) for r in c.execute('SELECT body FROM audit ORDER BY seq')]
    def checkpoint(self):
        events=self.audit(); return len(events),events[-1]['hash'] if events else '0'*64
    def verify(self,trusted_checkpoint): return verify_audit(self.audit(),trusted_checkpoint)
