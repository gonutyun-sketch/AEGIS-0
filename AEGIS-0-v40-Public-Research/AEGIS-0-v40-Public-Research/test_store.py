import unittest, tempfile, sqlite3
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from enterprise_store import Store, Denied
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'lab.sqlite'; self.t=100; self.m=self.open()
    def open(self): return Store(self.path,lambda:self.t)
    def approved(self):
        r=self.m.prepare('bob','A',['1']); self.m.approve('carol',r); self.m.approve('dan',r); return r
    def test_mask(self): self.assertEqual(self.m.read('alice','A',['1']),[{'id':'1','status':'synthetic'}])
    def test_tenant(self): self.assertRaises(Denied,self.m.read,'eve','A',['1'])
    def test_admin(self): self.assertRaises(Denied,self.m.read,'admin','A',['1'])
    def test_mfa(self): self.assertRaises(Denied,self.m.read,'unverified','A',['1'])
    def test_device(self): self.assertRaises(Denied,self.m.read,'unmanaged','A',['1'])
    def test_restart_quota(self): self.m.read('alice','A',list('01234')); self.assertRaises(Denied,self.open().read,'alice','A',['5'])
    def test_rolling(self):
        self.m.read('alice','A',list('01234')); self.t+=59; self.assertRaises(Denied,self.m.read,'alice','A',['5']); self.t+=1; self.assertTrue(self.m.read('alice','A',['5']))
    def test_restart_approval(self): r=self.approved(); self.assertIn('private',self.open().export('bob',r)[0])
    def test_restart_consumed(self): r=self.approved(); self.m.export('bob',r); self.assertRaises(Denied,self.open().export,'bob',r)
    def test_duplicate_vote(self):
        r=self.m.prepare('bob','A',['1']); self.m.approve('carol',r); self.m.approve('carol',r); self.assertRaises(Denied,self.m.export,'bob',r)
    def test_expiry(self): r=self.approved(); self.t+=60; self.assertRaises(Denied,self.m.export,'bob',r)
    def test_owner(self): r=self.approved(); self.assertRaises(Denied,self.m.export,'alice',r)
    def test_revoke_approver(self): r=self.approved(); self.m.fixture_revoke('dan'); self.assertRaises(Denied,self.open().export,'bob',r)
    def test_revoke_reader(self): self.m.fixture_revoke('alice'); self.assertRaises(Denied,self.open().read,'alice','A',['1'])
    def test_clock(self): self.m.read('alice','A',['1']); self.t-=1; self.assertRaises(Denied,self.open().read,'alice','A',['2'])
    def test_expiry_cannot_reverse_after_denial(self):
        r=self.approved(); self.t+=60; self.assertRaises(Denied,self.m.export,'bob',r)
        self.t-=1; self.assertRaises(Denied,self.open().export,'bob',r)
    def test_audit(self): self.m.read('alice','A',['1']); self.assertTrue(self.open().verify(self.m.checkpoint()))
    def test_audit_no_payload(self): r=self.approved(); self.m.export('bob',r); self.assertNotIn('DEMO-',str(self.m.audit()))
    def test_audit_old_checkpoint(self): p=self.m.checkpoint(); self.m.read('alice','A',['1']); self.assertFalse(self.m.verify(p))
    def test_atomic_failure(self):
        r=self.approved()
        with patch.object(self.m,'_log',side_effect=sqlite3.OperationalError('simulated disk failure')): self.assertRaises(sqlite3.OperationalError,self.m.export,'bob',r)
        self.assertIn('private',self.open().export('bob',r)[0])
    def test_concurrent_export(self):
        r=self.approved()
        def attempt(_):
            try: self.open().export('bob',r); return 1
            except Denied: return 0
        with ThreadPoolExecutor(max_workers=8) as p: self.assertEqual(sum(p.map(attempt,range(16))),1)
    def test_concurrent_quota(self):
        def attempt(i):
            try: self.open().read('alice','A',[str(i%20)]); return 1
            except Denied: return 0
        with ThreadPoolExecutor(max_workers=8) as p: self.assertEqual(sum(p.map(attempt,range(32))),5)
    def test_bad_ids(self): self.assertRaises(Denied,self.m.read,'alice','A',[[]])
    def test_request_isolation(self):
        r=self.approved(); r2=self.m.prepare('bob','A',['1']); self.assertRaises(Denied,self.m.export,'bob',r2)
if __name__=='__main__': unittest.main()
