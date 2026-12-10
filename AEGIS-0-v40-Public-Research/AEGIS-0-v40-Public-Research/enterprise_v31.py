"""Offline synthetic lab only. TOTP is not phishing-resistant; trusted OS/operator."""
import hmac
import json
import re
import secrets
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from enterprise_v30 import IntegratedStore, IntegratedGateway, _password, _hash
from enterprise_sessions import Denied, IDENTITIES
from enterprise_gateway import MAX_REQUEST, _unique, _reject_constant


def _totp(seed, now):
    return TOTP(seed, 8, hashes.SHA256(), 30).generate(now)


class MFAStore(IntegratedStore):
    """New lab DB only. Never expose inherited fixture methods as remote APIs."""
    _supports_mfa31 = True

    def __init__(self, path, key, mfa_key, clock=None):
        if type(mfa_key) is not bytes or len(mfa_key) != 32 or mfa_key == key:
            raise ValueError('independent 32-byte authenticator encryption key required')
        self._mfa = AESGCM(mfa_key)
        super().__init__(path, key, clock)
        with self._tx() as c:
            if (not getattr(self, '_supports_v32', False) and c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='global_budget32'").fetchone()):
                raise Denied('v32 database requires HardenedStore')
            c.execute('CREATE TABLE IF NOT EXISTS mfa31 (actor TEXT PRIMARY KEY, nonce BLOB NOT NULL, sealed BLOB NOT NULL, last_step INTEGER NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS mfa_setup31 (id INTEGER PRIMARY KEY CHECK(id=1), nonce BLOB NOT NULL, proof BLOB NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS mfa_budget31 (actor TEXT PRIMARY KEY, window INTEGER NOT NULL, count INTEGER NOT NULL)')
            row = c.execute('SELECT nonce,proof FROM mfa_setup31 WHERE id=1').fetchone()
            if row:
                if self._mfa.decrypt(row[0], row[1], b'AEGIS31/setup') != b'AEGIS31':
                    raise ValueError('authenticator key rejected')
            elif c.execute('SELECT 1 FROM setup30').fetchone():
                raise Denied('fresh v31 database required; no implicit migration')

    @staticmethod
    def _seed_aad(actor):
        return b'AEGIS31/seed/' + actor.encode('ascii')

    def fixture_provision(self, passwords, seeds):
        expected = {a for a,i in IDENTITIES.items() if i.mfa and i.managed}
        if (type(seeds) is not dict or set(seeds) != expected or
                any(type(s) is not bytes or len(s) != 32 for s in seeds.values()) or
                len(set(seeds.values())) != len(seeds)):
            raise ValueError('distinct 32-byte authenticator seeds required')
        def extra(c):
            for actor, seed in seeds.items():
                nonce = secrets.token_bytes(12)
                c.execute('INSERT INTO mfa31 VALUES(?,?,?,-1)', (actor, nonce, self._mfa.encrypt(nonce, seed, self._seed_aad(actor))))
            nonce = secrets.token_bytes(12)
            c.execute('INSERT INTO mfa_setup31 VALUES(1,?,?)', (nonce, self._mfa.encrypt(nonce,b'AEGIS31',b'AEGIS31/setup')))
        return self._provision(passwords, extra)

    def _resolve_actor(self, c, credential, now, action):
        if not c.execute('SELECT 1 FROM mfa_setup31').fetchone():
            raise Denied('not provisioned')
        return super()._resolve_actor(c, credential, now, action)

    def _admit_login(self, c, now):
        """Optional extra admission policy, executed in the login transaction."""

    def login(self, actor, password, otp=None):
        pw = _password(password)
        if type(actor) is not str or len(actor)>64 or type(otp) is not str or re.fullmatch(r'[0-9]{8}',otp) is None:
            raise Denied('authentication denied')
        token = None
        with self._tx() as c:
            now = self._now(c)
            if not c.execute('SELECT 1 FROM mfa_setup31').fetchone():
                raise Denied('not provisioned')
            window = now//60
            # Fixed fixture accounts bound table cardinality. Unknown names share a bucket.
            bucket = actor if actor in IDENTITIES and IDENTITIES[actor].mfa and IDENTITIES[actor].managed else 'unknown'
            row = c.execute('SELECT window,count FROM mfa_budget31 WHERE actor=?',(bucket,)).fetchone()
            count = row[1] if row and row[0]==window else 0
            if count>=5:
                raise Denied('authentication denied')
            self._admit_login(c, now)
            c.execute('INSERT OR REPLACE INTO mfa_budget31 VALUES(?,?,?)',(bucket,window,count+1))
            row = c.execute('SELECT salt,verifier FROM credentials30 WHERE actor=?',(actor,)).fetchone()
            candidate = _hash(pw,row[0] if row else b'\0'*32)
            password_ok = hmac.compare_digest(candidate,row[1] if row else b'\0'*32) and row is not None
            seed_row = c.execute('SELECT nonce,sealed,last_step FROM mfa31 WHERE actor=?',(actor,)).fetchone()
            seed = b'\0'*32
            seed_ok = False
            if seed_row is not None and bucket != 'unknown':
                try:
                    seed = self._mfa.decrypt(seed_row[0],seed_row[1],self._seed_aad(actor))
                    seed_ok = len(seed)==32
                except (InvalidTag, ValueError, TypeError):
                    pass
            step = now//30
            otp_ok = hmac.compare_digest(_totp(seed if seed_ok else b'\0'*32, now),otp.encode('ascii'))
            ok = password_ok and seed_ok and otp_ok and step>seed_row[2]
            if ok:
                try: self._identity(c,actor)
                except Denied: ok=False
            if ok:
                c.execute('DELETE FROM sessions WHERE expiry<=?',(now,))
                ok=c.execute('SELECT count(*) FROM sessions WHERE actor=?',(actor,)).fetchone()[0]<4
            if ok:
                token=secrets.token_hex(32)
                c.execute('UPDATE mfa31 SET last_step=? WHERE actor=?',(step,actor))
                c.execute('INSERT INTO sessions VALUES(?,?,?)',(self._digest(token),actor,now+300))
            self._log(c,actor if ok else 'unknown','login31','allow' if ok else 'deny','authentication result')
        if token is None:
            raise Denied('authentication denied')
        return token

    def logout(self, token):
        def op(c,n,actor):
            c.execute('DELETE FROM sessions WHERE digest=?',(self._digest(token),))
        return self._run(token,'logout31',op)


class MFAGateway(IntegratedGateway):
    def login(self, body):
        try:
            if type(body) is not bytes or not 1<=len(body)<=MAX_REQUEST:
                raise ValueError('invalid request')
            req=json.loads(body.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_reject_constant)
            if type(req) is not dict or set(req)!={'actor','password','otp'}:
                raise ValueError('invalid request')
            return {'ok':True,'token':self.store.login(req['actor'],req['password'],req['otp'])}
        except (ValueError,RecursionError): return {'ok':False,'error':'invalid_request'}
        except Denied: return {'ok':False,'error':'denied'}
        except Exception: return {'ok':False,'error':'unavailable'}

    def dispatch(self, token, body):
        # All other requests retain existing bounded parser and authorization.
        if type(body) is bytes and 1<=len(body)<=MAX_REQUEST:
            try:
                req=json.loads(body.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_reject_constant)
                if req=={'action':'logout'}:
                    self.store.logout(token)
                    return {'ok':True,'result':None}
            except Denied: return {'ok':False,'error':'denied'}
            except (ValueError,RecursionError): return {'ok':False,'error':'invalid_request'}
            except Exception: return {'ok':False,'error':'unavailable'}
        return super().dispatch(token,body)
