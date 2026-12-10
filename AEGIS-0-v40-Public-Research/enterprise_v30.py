"""Synthetic-only local reference implementation. Not a production IdP or server."""
import hashlib
import hmac
import json
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from enterprise_sessions import SessionStore, Denied, IDENTITIES
from enterprise_lab import RECORDS
from enterprise_gateway import Gateway, _unique, _reject_constant, MAX_REQUEST


def _password(value):
    if type(value) is not str:
        raise Denied('authentication denied')
    try:
        b = value.encode('utf-8')
    except UnicodeError:
        raise Denied('authentication denied') from None
    if not 16 <= len(b) <= 256:
        raise Denied('authentication denied')
    return b


def _hash(pw, salt):
    return hashlib.scrypt(pw, salt=salt, n=2**15, r=8, p=3, dklen=32, maxmem=64*1024*1024)


class IntegratedStore(SessionStore):
    """Local trust boundary: the operator and OS are trusted; keys supplied separately."""
    def __init__(self, path, key, clock=None):
        if type(key) is not bytes or len(key) != 32:
            raise ValueError('independent 32-byte record key required')
        self._aead = AESGCM(key)
        super().__init__(path, clock)
        with self._tx() as c:
            if (not getattr(self, "_supports_mfa31", False) and
                    c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mfa_setup31'").fetchone()):
                raise Denied("v31 database requires MFAStore")
            c.execute('CREATE TABLE IF NOT EXISTS records30 (tenant TEXT, id TEXT, nonce BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(tenant,id))')
            c.execute('CREATE TABLE IF NOT EXISTS credentials30 (actor TEXT PRIMARY KEY, salt BLOB NOT NULL, verifier BLOB NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS login_budget30 (id INTEGER PRIMARY KEY CHECK(id=1), window INTEGER NOT NULL, count INTEGER NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS setup30 (id INTEGER PRIMARY KEY CHECK(id=1), nonce BLOB NOT NULL, proof BLOB NOT NULL)')
            row = c.execute('SELECT nonce,proof FROM setup30 WHERE id=1').fetchone()
            if row:
                if self._aead.decrypt(row[0], row[1], b'AEGIS30/key-check') != b'AEGIS30':
                    raise ValueError('record key rejected')

    @staticmethod
    def _aad(tenant, ident):
        return b'AEGIS30/record/' + json.dumps([tenant, ident], separators=(',', ':')).encode('ascii')

    def fixture_provision(self, passwords):
        """One-time trusted local setup. No user-supplied roles or records."""
        return self._provision(passwords)

    def _provision(self, passwords, extra=None):
        expected = {a for a,i in IDENTITIES.items() if i.mfa and i.managed}
        if type(passwords) is not dict or set(passwords) != expected:
            raise ValueError('all trusted fixture accounts required')
        prepared = {a: _password(p) for a,p in passwords.items()}
        if len(set(prepared.values())) != len(prepared):
            raise ValueError('distinct passwords required')
        with self._tx() as c:
            self._now(c)
            if c.execute('SELECT 1 FROM setup30').fetchone():
                raise Denied('already provisioned')
            if any(c.execute('SELECT 1 FROM '+table+' LIMIT 1').fetchone() for table in ('records30','credentials30','sessions','requests','audit')):
                raise Denied('fresh database required')
            for actor,pw in prepared.items():
                salt=secrets.token_bytes(32)
                c.execute('INSERT INTO credentials30 VALUES(?,?,?)',(actor,salt,_hash(pw,salt)))
            for tenant, records in RECORDS.items():
                for ident, record in records.items():
                    nonce=secrets.token_bytes(12)
                    data=json.dumps(record,sort_keys=True,separators=(',',':')).encode()
                    c.execute('INSERT INTO records30 VALUES(?,?,?,?)',(tenant,ident,nonce,self._aead.encrypt(nonce,data,self._aad(tenant,ident))))
            nonce=secrets.token_bytes(12)
            c.execute('INSERT INTO setup30 VALUES(1,?,?)',(nonce,self._aead.encrypt(nonce,b'AEGIS30',b'AEGIS30/key-check')))
            if extra is not None:
                extra(c)
            self._log(c,'unknown','provision30','allow','synthetic records provisioned')

    def _resolve_actor(self,c,credential,now,action):
        if not c.execute('SELECT 1 FROM setup30 WHERE id=1').fetchone():
            raise Denied('not provisioned')
        return super()._resolve_actor(c,credential,now,action)

    def fixture_issue(self,*args,**kwargs):
        raise Denied('use local password authentication')

    def login(self, actor, password):
        pw=_password(password)
        if type(actor) is not str or len(actor)>64:
            raise Denied('authentication denied')
        token=None
        with self._tx() as c:
            now=self._now(c)
            if not c.execute('SELECT 1 FROM setup30').fetchone():
                raise Denied('not provisioned')
            window=now//60
            row=c.execute('SELECT window,count FROM login_budget30 WHERE id=1').fetchone()
            count=row[1] if row and row[0]==window else 0
            if count>=12:
                raise Denied('authentication denied')
            c.execute('INSERT OR REPLACE INTO login_budget30 VALUES(1,?,?)',(window,count+1))
            row=c.execute('SELECT salt,verifier FROM credentials30 WHERE actor=?',(actor,)).fetchone()
            candidate=_hash(pw,row[0] if row else b'\0'*32)
            ok=hmac.compare_digest(candidate,row[1] if row else b'\0'*32) and row is not None
            if ok:
                try: self._identity(c,actor)
                except Denied: ok=False
            if ok:
                c.execute('DELETE FROM sessions WHERE expiry<=?',(now,))
                ok=c.execute('SELECT count(*) FROM sessions WHERE actor=?',(actor,)).fetchone()[0]<4
            if ok:
                token=secrets.token_hex(32)
                c.execute('INSERT INTO sessions VALUES(?,?,?)',(self._digest(token),actor,now+300))
            self._log(c,actor if ok else 'unknown','login30','allow' if ok else 'deny','authentication result')
        if token is None:
            raise Denied('authentication denied')
        return token

    def _record(self,c,tenant,ident):
        row=c.execute('SELECT nonce,payload FROM records30 WHERE tenant=? AND id=?',(tenant,ident)).fetchone()
        if not row:
            raise Denied('record unavailable')
        try:
            record=json.loads(self._aead.decrypt(row[0],row[1],self._aad(tenant,ident)))
            if type(record) is not dict or set(record)!={'id','status','private'} or record['id']!=ident or any(type(v) is not str for v in record.values()):
                raise ValueError('invalid record')
        except (InvalidTag,ValueError,TypeError):
            raise Denied('record unavailable') from None
        return record

    def read(self,actor,tenant,ids):
        def op(c,n,actor):
            selected=self._scope(c,actor,tenant,ids,'reader')
            self._charge(c,actor,tenant,len(selected),n)
            return [{'id':r['id'],'status':r['status']} for r in (self._record(c,tenant,i) for i in selected)]
        return self._run(actor,'read',op)

    def export(self,actor,rid):
        def op(c,n,actor):
            row=self._request(c,rid,n)
            if actor!=row[0]: raise Denied('request owner denied')
            approved=0
            for (v,) in c.execute('SELECT actor FROM votes WHERE req=?',(rid,)):
                try: a=self._identity(c,v,'approver')
                except Denied: continue
                if a.tenant==row[1] and v!=actor: approved+=1
            if approved<2: raise Denied('two approvals required')
            ids=json.loads(row[2]); self._charge(c,actor,row[1],len(ids),n)
            result=[self._record(c,row[1],i) for i in ids]
            c.execute('UPDATE requests SET used=1 WHERE id=?',(rid,))
            return result
        return self._run(actor,'export',op)


class IntegratedGateway(Gateway):
    """No listener; credentials go through an explicit local login boundary."""
    def login(self,body):
        try:
            if type(body) is not bytes or not 1<=len(body)<=MAX_REQUEST:
                raise ValueError('invalid request')
            req=json.loads(body.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_reject_constant)
            if type(req) is not dict or set(req)!={'actor','password'}:
                raise ValueError('invalid request')
            return {'ok':True,'token':self.store.login(req['actor'],req['password'])}
        except (ValueError,RecursionError): return {'ok':False,'error':'invalid_request'}
        except Denied: return {'ok':False,'error':'denied'}
        except Exception: return {'ok':False,'error':'unavailable'}
