import contextlib
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from enterprise_lab import IDENTITIES
from enterprise_sessions import Denied
from enterprise_v31 import _totp
from enterprise_v34 import RetailStore
from enterprise_v35 import AssuranceStore, gateway, PENDING_PER_ACTOR
from enterprise_retail_backup import seal_strict, inspect_strict

class AssuranceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.tmp.cleanup)
        cls.path=Path(cls.tmp.name)/'template.db'
        cls.keys=(secrets.token_bytes(32),secrets.token_bytes(32))
        cls.pw={a:secrets.token_hex(16) for a,i in IDENTITIES.items() if i.mfa and i.managed}
        cls.seeds={a:secrets.token_bytes(32) for a in cls.pw}
        s=RetailStore(cls.path,*cls.keys,lambda:120)
        s.fixture_provision(cls.pw,cls.seeds)
    def setUp(self):
        self.tmp2=tempfile.TemporaryDirectory();self.addCleanup(self.tmp2.cleanup)
        self.p=Path(self.tmp2.name)/'db';self.p.write_bytes(self.path.read_bytes())
        self.now=120;self.s=AssuranceStore(self.p,*self.keys,lambda:self.now)
    def login(self,a):return self.s.login(a,self.pw[a],_totp(self.seeds[a],self.now).decode())
    def count(self,table):
        with contextlib.closing(self.s._connect()) as c:return c.execute('SELECT count(*) FROM '+table).fetchone()[0]
    def test_sqlite_flags(self):
        import sqlite3
        with contextlib.closing(self.s._connect()) as c:
            self.assertEqual(c.execute('PRAGMA trusted_schema').fetchone(),(0,))
            self.assertTrue(c.getconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE))
    def test_pending_limit(self):
        b=self.login('bob')
        for _ in range(PENDING_PER_ACTOR):self.s.prepare(b,'A',['1'])
        with self.assertRaises(Denied):self.s.prepare(b,'A',['2'])
        self.assertEqual(self.count('requests'),PENDING_PER_ACTOR)
    def test_pending_persists(self):
        b=self.login('bob')
        for _ in range(PENDING_PER_ACTOR):self.s.prepare(b,'A',['1'])
        self.s=AssuranceStore(self.p,*self.keys,lambda:self.now)
        with self.assertRaises(Denied):self.s.prepare(b,'A',['2'])
    def test_expiry_cleanup(self):
        b=self.login('bob');r=self.s.prepare(b,'A',['1']); self.s.approve(self.login('carol'),r)
        self.now+=60;self.s.prepare(b,'A',['2'])
        self.assertEqual(self.count('votes'),0);self.assertEqual(self.count('requests'),1)
    def test_maintenance_preserves_active(self):
        b=self.login('bob');self.s.prepare(b,'A',['1']);self.s.fixture_maintenance()
        self.assertEqual(self.count('requests'),1)
        self.now+=301;self.s.fixture_maintenance()
        self.assertEqual(self.count('requests'),0);self.assertEqual(self.count('sessions'),0)
    def test_audit_capacity_rollback(self):
        b=self.login('bob');a=self.s.checkpoint()
        with patch('enterprise_v35.MAX_EVENTS',a[0]):
            with self.assertRaises(Denied):self.s.prepare(b,'A',['1'])
        self.assertEqual(self.count('requests'),0);self.assertEqual(self.s.checkpoint(),a)
    def test_audit_capacity_login_rollback(self):
        a=self.s.checkpoint()
        with patch('enterprise_v35.MAX_EVENTS',a[0]):
            with self.assertRaises(Denied):self.login('bob')
        self.assertEqual(self.count('sessions'),0)
        self.assertIsInstance(self.login('bob'),str)
    def test_audit_event_bound(self):
        a=self.s.checkpoint()
        with patch('enterprise_v35.MAX_EVENT_BYTES',1):
            with self.assertRaises(Denied):self.s.fixture_maintenance()
        self.assertEqual(self.s.checkpoint(),a)
    def test_backup_compat(self):
        self.s.fixture_maintenance(); a=self.s.checkpoint();k=secrets.token_bytes(32)
        b,d=seal_strict(self.s,k,a)
        self.assertEqual(inspect_strict(b,k,d,a)['audit_count'],a[0])
    def test_gateway_operator_not_exposed(self):
        b=self.login('bob')
        self.assertFalse(gateway(self.s).dispatch(b,b'{"action":"fixture_maintenance"}')['ok'])
    def test_gateway_rejects_legacy(self):
        s=RetailStore(self.p,*self.keys,lambda:self.now)
        with self.assertRaises(TypeError):gateway(s)
