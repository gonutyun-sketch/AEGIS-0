import contextlib, json, secrets, sqlite3, tempfile, unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
from enterprise_v30 import IntegratedStore
from enterprise_v31 import MFAStore, MFAGateway, Denied, IDENTITIES, _totp

class MFAResearchTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'lab.sqlite'; self.now=120
        self.record_key=secrets.token_bytes(32); self.mfa_key=secrets.token_bytes(32)
        self.s=MFAStore(self.path,self.record_key,self.mfa_key,lambda:self.now)
        self.g=MFAGateway(self.s)
        self.passwords={a:secrets.token_hex(16) for a,i in IDENTITIES.items() if i.mfa and i.managed}
        self.seeds={a:secrets.token_bytes(32) for a in self.passwords}
        self.s.fixture_provision(self.passwords,self.seeds)
    def code(self,a='alice'): return _totp(self.seeds[a],self.now).decode()
    def login(self,a='alice'): return self.s.login(a,self.passwords[a],self.code(a))
    def reopen(self): return MFAStore(self.path,self.record_key,self.mfa_key,lambda:self.now)
    def test_rfc_vector(self):
        self.assertEqual(_totp(b'12345678901234567890123456789012',59),b'46119246')
    def test_password_only(self):
        self.assertRaises(Denied,self.s.login,'alice',self.passwords['alice'])
        self.assertEqual(self.g.login(json.dumps({'actor':'alice','password':self.passwords['alice']}).encode())['error'],'invalid_request')
    def test_login_read(self):
        r=self.g.login(json.dumps({'actor':'alice','password':self.passwords['alice'],'otp':self.code()}).encode())
        self.assertTrue(r['ok']); self.assertEqual(self.s.read(r['token'],'A',['1']),[{'id':'1','status':'synthetic'}])
    def test_wrong_password(self): self.assertRaises(Denied,self.s.login,'alice','different-password-123',self.code())
    def test_wrong_code(self):
        wrong='00000000' if self.code()!='00000000' else '11111111'
        self.assertRaises(Denied,self.s.login,'alice',self.passwords['alice'],wrong)
    def test_replay_persists(self):
        self.login(); s=self.reopen()
        self.assertRaises(Denied,s.login,'alice',self.passwords['alice'],self.code()); self.now+=30
        self.assertTrue(s.login('alice',self.passwords['alice'],self.code()))
    def test_concurrent_code(self):
        def attempt(_):
            try: self.login(); return True
            except Denied: return False
        with ThreadPoolExecutor(max_workers=2) as pool: self.assertEqual(sum(pool.map(attempt,range(2))),1)
    def test_seed_not_plaintext(self):
        raw=self.path.read_bytes()
        for s in self.seeds.values(): self.assertNotIn(s,raw)
    def test_seed_integrity(self):
        with contextlib.closing(sqlite3.connect(self.path)) as c,c:
            c.execute("UPDATE mfa31 SET sealed=zeroblob(length(sealed)) WHERE actor='alice'")
        self.assertRaises(Denied,self.login)
    def test_seed_binding(self):
        with contextlib.closing(sqlite3.connect(self.path)) as c,c:
            c.execute("UPDATE mfa31 SET (nonce,sealed)=(SELECT nonce,sealed FROM mfa31 WHERE actor='bob') WHERE actor='alice'")
        self.assertRaises(Denied,self.s.login,'alice',self.passwords['alice'],self.code('bob'))
    def test_key_separation(self):
        self.assertRaises(ValueError,MFAStore,self.path,self.record_key,self.record_key)
        self.assertRaises(InvalidTag,MFAStore,self.path,self.record_key,secrets.token_bytes(32))
    def test_legacy_downgrade(self): self.assertRaises(Denied,IntegratedStore,self.path,self.record_key)
    def test_logout(self):
        token=self.login(); self.assertTrue(self.g.dispatch(token,b'{"action":"logout"}')['ok'])
        self.assertRaises(Denied,self.reopen().read,token,'A',['1'])
    def test_account_budget(self):
        for _ in range(5): self.assertRaises(Denied,self.s.login,'alice','different-password-123',self.code())
        self.assertRaises(Denied,self.reopen().login,'alice',self.passwords['alice'],self.code())
        self.assertTrue(self.login('eve')); self.now+=60; self.assertTrue(self.login())
    def test_audit_rollback(self):
        with patch.object(self.s,'_log',side_effect=sqlite3.OperationalError): self.assertRaises(sqlite3.OperationalError,self.login)
        self.assertTrue(self.login())
    def test_revoked(self):
        self.s.fixture_revoke('alice'); self.assertRaises(Denied,self.login)
    def test_atomic_provision(self):
        path=self.path.parent/'fresh.sqlite'; s=MFAStore(path,self.record_key,self.mfa_key,lambda:self.now)
        with patch.object(s,'_log',side_effect=sqlite3.OperationalError): self.assertRaises(sqlite3.OperationalError,s.fixture_provision,self.passwords,self.seeds)
        self.assertRaises(Denied,s.login,'alice',self.passwords['alice'],self.code())
        s.fixture_provision(self.passwords,self.seeds); self.assertTrue(s.login('alice',self.passwords['alice'],self.code()))
    def test_old_database(self):
        path=self.path.parent/'old.sqlite'; s=IntegratedStore(path,self.record_key,lambda:self.now)
        s.fixture_provision(self.passwords)
        self.assertRaises(Denied,MFAStore,path,self.record_key,self.mfa_key,lambda:self.now)
