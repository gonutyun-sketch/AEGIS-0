import contextlib
import hashlib
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from enterprise_lab import IDENTITIES
from enterprise_sessions import Denied
from enterprise_v31 import _totp
from enterprise_v32 import HardenedStore, StrictGateway
from enterprise_v34 import RetailStore
from enterprise_retail_backup import seal_strict,inspect_strict

class RetailTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.path=Path(cls.tmp.name)/'template.db'
        cls.keys=(secrets.token_bytes(32),secrets.token_bytes(32))
        cls.pw={a:secrets.token_hex(16) for a,i in IDENTITIES.items() if i.mfa and i.managed}
        cls.seeds={a:secrets.token_bytes(32) for a in cls.pw}
        s=RetailStore(cls.path,*cls.keys,lambda:120)
        s.fixture_provision(cls.pw,cls.seeds)
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.p=Path(self.temp.name)/'lab.db';self.p.write_bytes(self.path.read_bytes())
        self.now=120;self.s=RetailStore(self.p,*self.keys,lambda:self.now)
    def login(self,a): return self.s.login(a,self.pw[a],_totp(self.seeds[a],self.now).decode())
    def read(self,t,ids): return self.s.read(t,'A',ids)
    def approved(self):
        b,c,d=(self.login(a) for a in ('bob','carol','dan'))
        r=self.s.prepare(b,'A',['1']);self.s.approve(c,r);self.s.approve(d,r);return b,r
    def test_pause_preserves_read(self):
        a=self.login('alice'); b=self.login('bob');self.s.fixture_set_export_pause('A',True)
        self.assertEqual(self.read(a,['1']),[{'id':'1','status':'synthetic'}])
        with self.assertRaises(Denied):self.s.prepare(b,'A',['1'])
    def test_pending_not_revived(self):
        b,r=self.approved(); self.s.fixture_set_export_pause('A',True);self.s.fixture_set_export_pause('A',False)
        with self.assertRaises(Denied):self.s.export(b,r)
        self.assertIsInstance(self.s.prepare(b,'A',['1']),str)
    def test_restart_pause(self):
        b=self.login('bob');self.s.fixture_set_export_pause('A',True)
        self.s=RetailStore(self.p,*self.keys,lambda:self.now)
        with self.assertRaises(Denied):self.s.prepare(b,'A',['1'])
    def test_daily_actor(self):
        a=self.login('alice'); self.read(a,['0','1','2','3','4']);self.now+=61
        self.read(a,['5','6','7']);self.now+=61
        with self.assertRaises(Denied): self.read(a,['8'])
    def test_daily_persists(self):
        a=self.login('alice');self.read(a,['0','1','2','3','4']);self.now+=61
        self.s=RetailStore(self.p,*self.keys,lambda:self.now)
        with self.assertRaises(Denied):self.read(a,['5','6','7','8'])
    def test_rolling_expiry(self):
        a=self.login('alice');self.read(a,['0','1','2','3','4']);self.now+=86400
        a=self.login('alice');self.assertEqual(len(self.read(a,['0','1','2','3','4'])),5)
    def test_daily_tenant(self):
        a=self.login('alice');self.read(a,['0','1','2','3','4']);self.now+=61
        self.read(a,['5','6','7']);self.now+=61
        b,c,d=(self.login(u) for u in ('bob','carol','dan'))
        r=self.s.prepare(b,'A',['0','1','2','3','4']);self.s.approve(c,r);self.s.approve(d,r)
        with self.assertRaises(Denied):self.s.export(b,r)
    def test_budget_rollback(self):
        a=self.login('alice');self.read(a,['0','1','2','3','4']);self.now+=61
        with self.assertRaises(Denied):self.read(a,['5','6','7','8'])
        self.assertEqual(len(self.read(a,['5','6','7'])),3)
    def test_downgrade(self):
        with self.assertRaises(Denied):HardenedStore(self.p,*self.keys,lambda:self.now)
    def test_operator_not_remote(self):
        a=self.login('alice'); g=StrictGateway(self.s)
        self.assertFalse(g.dispatch(a,b'{"action":"fixture_set_export_pause","tenant":"A","paused":true}')['ok'])
    def test_backup(self):
        self.s.fixture_set_export_pause('A',True); a=self.s.checkpoint();key=secrets.token_bytes(32)
        b,d=seal_strict(self.s,key,a)
        self.assertEqual(inspect_strict(b,key,d,a)['audit_count'],a[0])
        self.assertFalse(inspect_strict(b,key,d,a)['live_restore'])
    def test_backup_policy_missing(self):
        with self.s._tx() as c:c.execute("DELETE FROM retail_policy34 WHERE tenant='A'")
        with self.assertRaises(ValueError):seal_strict(self.s,secrets.token_bytes(32),self.s.checkpoint())
    def test_other_tenant(self):
        e=self.login('eve');self.s.fixture_set_export_pause('A',True)
        self.assertEqual(len(self.s.read(e,'B',['1'])),1)
    def test_legacy_backup_rejected(self):
        from enterprise_v33 import seal_strict as seal_old
        s=HardenedStore(Path(self.temp.name)/'old.db',*self.keys,lambda:self.now)
        k=secrets.token_bytes(32);a=s.checkpoint();b,d=seal_old(s,k,a)
        with self.assertRaises(ValueError):inspect_strict(b,k,d,a)
    def test_invalid_operator_policy(self):
        with self.assertRaises(Denied):self.s.fixture_set_export_pause('A',1)
    def test_audit_no_private_data(self):
        b,r=self.approved();self.assertEqual(self.s.export(b,r)[0]['private'],'DEMO-A-1')
        self.assertNotIn('DEMO-A-1',str(self.s.audit()))

if __name__=='__main__':unittest.main()
