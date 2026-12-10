import contextlib
import hashlib
import json
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
from enterprise_v32 import HardenedStore
from enterprise_v33 import seal_strict, inspect_strict
from enterprise_recovery import seal_snapshot

class StrictBackupTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.path=Path(d.name)/'lab.sqlite'
        self.s=HardenedStore(self.path,secrets.token_bytes(32),secrets.token_bytes(32),lambda:120)
        self.key=secrets.token_bytes(32)
        self.event()
        self.anchor=self.s.checkpoint()
    def event(self):
        with self.s._tx() as c: self.s._log(c,'unknown','test','allow','synthetic test')
    def seal(self): return seal_strict(self.s,self.key,self.anchor)
    def inspect(self,b,d,a=None): return inspect_strict(b,self.key,d,self.anchor if a is None else a)
    def sql(self,statement,args=()):
        with contextlib.closing(sqlite3.connect(self.path)) as c,c: c.execute(statement,args)
    def test_roundtrip(self):
        b,d=self.seal(); self.assertEqual(self.inspect(b,d),{'audit_count':1,'schema_verified':True,'sessions_reactivated':False,'live_restore':False})
    def test_readonly(self):
        before=self.path.read_bytes(); b,d=self.seal(); self.inspect(b,d); self.assertEqual(before,self.path.read_bytes())
    def test_old_checkpoint_rejected(self):
        self.event(); self.assertRaises(ValueError,self.seal)
    def test_wrong_checkpoint(self):
        b,d=self.seal(); self.event(); self.assertRaises(InvalidTag,self.inspect,b,d,self.s.checkpoint())
    def test_changed_audit(self):
        self.sql('UPDATE audit SET body=? WHERE seq=1',(json.dumps({'seq':1}),)); self.assertRaises(ValueError,self.seal)
    def test_wrong_key(self):
        b,d=self.seal(); self.assertRaises(InvalidTag,inspect_strict,b,secrets.token_bytes(32),d,self.anchor)
    def test_wrong_digest(self):
        b,d=self.seal(); self.assertRaises(ValueError,self.inspect,b,'0'*64)
    def test_damaged_backup(self):
        b,d=self.seal(); b=b[:-1]+bytes([b[-1]^1]); self.assertRaises(InvalidTag,self.inspect,b,hashlib.sha256(b).hexdigest())
    def test_extra_schema(self):
        self.sql('CREATE TABLE unexpected (id INTEGER)'); self.assertRaises(ValueError,self.seal)
    def test_missing_schema(self):
        self.sql('DROP INDEX session_actor'); self.assertRaises(ValueError,self.seal)
    def test_foreign_key_violation(self):
        self.sql('INSERT INTO votes VALUES(?,?)',('nonexistent','carol')); self.assertRaises(ValueError,self.seal)
    def test_limit(self):
        with patch('enterprise_v33.LIMIT',1): self.assertRaises(ValueError,self.seal)
    def test_legacy_format_rejected(self):
        b,d,a=seal_snapshot(self.s,self.key,self.anchor); self.assertRaises(ValueError,self.inspect,b,d)
    def test_provisioned_mfa_snapshot(self):
        from enterprise_lab import IDENTITIES
        from enterprise_v31 import _totp
        from enterprise_v32 import StrictGateway
        path=self.path.with_name('provisioned.sqlite')
        s=HardenedStore(path,secrets.token_bytes(32),secrets.token_bytes(32),lambda:120)
        pw={a:secrets.token_hex(16) for a,v in IDENTITIES.items() if v.mfa and v.managed}
        seeds={a:secrets.token_bytes(32) for a in pw}
        s.fixture_provision(pw,seeds)
        g=StrictGateway(s)
        token=s.login('alice',pw['alice'],_totp(seeds['alice'],120).decode())
        self.assertTrue(g.dispatch(token,b'{"action":"read","tenant":"A","ids":["1"]}')['ok'])
        anchor=s.checkpoint(); b,d=seal_strict(s,self.key,anchor)
        self.assertEqual(inspect_strict(b,self.key,d,anchor)['audit_count'],anchor[0])
        self.assertEqual(s.checkpoint(),anchor)
    def test_invalid_anchor(self):
        self.assertRaises(ValueError,seal_strict,self.s,self.key,(True,'0'*64))
    def test_bounded_audit(self):
        with patch('enterprise_v32.MAX_EVENT_BYTES',1): self.assertRaises(ValueError,self.seal)

if __name__=='__main__': unittest.main()
