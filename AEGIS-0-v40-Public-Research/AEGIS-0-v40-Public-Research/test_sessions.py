from contextlib import closing
import unittest, tempfile, sqlite3
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from enterprise_sessions import SessionStore, Denied

class Sessions(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'lab.sqlite'; self.t=100
        self.s=self.open()
    def open(self): return SessionStore(self.path,lambda:self.t)
    def issue(self,name='alice',ttl=300): return self.s.fixture_issue(name,ttl)
    def approved(self):
        bob=self.issue('bob'); rid=self.s.prepare(bob,'A',['1'])
        self.s.approve(self.issue('carol'),rid); self.s.approve(self.issue('dan'),rid)
        return bob,rid
    def test_valid(self): self.assertEqual(self.s.read(self.issue(),'A',['1']),[{'id':'1','status':'synthetic'}])
    def test_no_raw_identity(self): self.assertRaises(Denied,self.s.read,'alice','A',['1'])
    def test_unknown(self): self.assertRaises(Denied,self.s.read,'f'*64,'A',['1'])
    def test_bad_type(self): self.assertRaises(Denied,self.s.read,[],'A',['1'])
    def test_expiry(self):
        a=self.issue(ttl=1); self.t+=1; self.assertRaises(Denied,self.open().read,a,'A',['1'])
    def test_revocation(self):
        a=self.issue(); self.s.fixture_revoke_session(a); self.assertRaises(Denied,self.open().read,a,'A',['1'])
    def test_account_revocation(self):
        a=self.issue(); self.s.fixture_revoke('alice'); self.assertRaises(Denied,self.open().read,a,'A',['1'])
    def test_cross_tenant(self): self.assertRaises(Denied,self.s.read,self.issue('eve'),'A',['1'])
    def test_admin(self): self.assertRaises(Denied,self.s.read,self.issue('admin'),'A',['1'])
    def test_fixture_mfa(self): self.assertRaises(Denied,self.issue,'unverified')
    def test_fixture_device(self): self.assertRaises(Denied,self.issue,'unmanaged')
    def test_restart(self): self.assertTrue(self.open().read(self.issue(),'A',['1']))
    def test_token_not_stored(self):
        token=self.issue(); self.s.read(token,'A',['1'])
        self.assertNotIn(token.encode(),self.path.read_bytes()); self.assertNotIn(token,str(self.s.audit()))
    def test_cap(self):
        for _ in range(4): self.issue()
        self.assertRaises(Denied,self.issue)
    def test_expired_cleanup(self):
        for _ in range(4): self.issue(ttl=1)
        self.t+=1; self.assertTrue(self.issue())
    def test_bad_ttl(self):
        for x in (0,-1,901,True,'30'): self.assertRaises(Denied,self.issue,'alice',x)
    def test_export(self):
        token,rid=self.approved(); self.assertIn('private',self.open().export(token,rid)[0])
    def test_freeze(self):
        a=self.issue(); e=self.issue('eve'); self.s.fixture_suspend('A')
        self.assertRaises(Denied,self.open().read,a,'A',['1']); self.assertRaises(Denied,self.issue)
        self.assertTrue(self.s.read(e,'B',['1']))
    def test_resume(self):
        token,rid=self.approved(); self.s.fixture_suspend('A'); self.open().fixture_resume('A')
        self.assertRaises(Denied,self.s.export,token,rid)
        self.assertRaises(Denied,self.s.export,self.issue('bob'),rid)
        self.assertTrue(self.s.read(self.issue(),'A',['1']))
    def test_freeze_audit_atomic(self):
        a=self.issue()
        with patch.object(self.s,'_log',side_effect=sqlite3.OperationalError('simulated')):
            self.assertRaises(sqlite3.OperationalError,self.s.fixture_suspend,'A')
        self.assertTrue(self.open().read(a,'A',['1']))
    def test_issue_audit_atomic(self):
        with patch.object(self.s,'_log',side_effect=sqlite3.OperationalError('simulated')):
            self.assertRaises(sqlite3.OperationalError,self.issue)
        with closing(sqlite3.connect(self.path)) as c, c: self.assertEqual(c.execute('SELECT count(*) FROM sessions').fetchone()[0],0)
    def test_concurrent_export(self):
        token,rid=self.approved()
        def run(_):
            try: self.open().export(token,rid); return 1
            except Denied: return 0
        with ThreadPoolExecutor(max_workers=8) as p: self.assertEqual(sum(p.map(run,range(16))),1)
    def test_concurrent_issue_cap(self):
        def run(_):
            try: self.open().fixture_issue('alice'); return 1
            except Denied: return 0
        with ThreadPoolExecutor(max_workers=8) as p: self.assertEqual(sum(p.map(run,range(16))),4)
    def test_audit(self):
        self.s.read(self.issue(),'A',['1']); self.s.fixture_suspend('A'); self.s.fixture_resume('A')
        self.assertTrue(self.open().verify(self.s.checkpoint()))
    def test_clock_rollback(self):
        token=self.issue(ttl=1); self.t+=1; self.assertRaises(Denied,self.s.read,token,'A',['1'])
        self.t-=1; self.assertRaises(Denied,self.open().read,token,'A',['1'])
