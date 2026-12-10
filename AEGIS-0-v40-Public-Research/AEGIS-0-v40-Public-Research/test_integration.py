from contextlib import closing
import json, os, tempfile, unittest, hashlib, sqlite3
from pathlib import Path
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
from enterprise_sessions import SessionStore
from enterprise_gateway import Gateway
from enterprise_recovery import seal_snapshot, inspect_snapshot, verify_extension, review_alerts

class Integration(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.s=SessionStore(Path(tmp.name)/'db.sqlite',lambda:100)
        self.g=Gateway(self.s); self.key=os.urandom(32)
        self.a=self.s.fixture_issue('alice'); self.anchor=self.s.checkpoint()
    def call(self,token,action,**kwargs):
        return self.g.dispatch(token,json.dumps(dict(action=action,**kwargs)).encode())
    def read(self,token=None,tenant='A'):
        return self.call(self.a if token is None else token,'read',tenant=tenant,ids=['1'])
    def snap(self): return seal_snapshot(self.s,self.key,self.anchor)
    def test_masked(self): self.assertEqual(self.read(),{'ok':True,'result':[{'id':'1','status':'synthetic'}]})
    def test_cross_tenant(self): self.assertEqual(self.read(tenant='B')['error'],'denied')
    def test_invalid_token(self): self.assertEqual(self.read('alice')['error'],'denied')
    def test_extra_field(self): self.assertEqual(self.call(self.a,'read',tenant='A',ids=['1'],actor='admin')['error'],'invalid_request')
    def test_invalid_json(self):
        for body in (b'',b'\xff',b'[]',b'{',b' '*4097,b'{"action":"read","action":"export"}',b'{"action":NaN}',b'['*2000+b']'*2000):
            with self.subTest(body=body[:40]): self.assertEqual(self.g.dispatch(self.a,body)['error'],'invalid_request')
    def test_no_fixture(self):
        for op in ('fixture_issue','fixture_suspend','audit','checkpoint','verify','__dict__'):
            self.assertEqual(self.call(self.a,op)['error'],'invalid_request')
    def test_export_flow(self):
        b=self.s.fixture_issue('bob'); c=self.s.fixture_issue('carol'); d=self.s.fixture_issue('dan')
        rid=self.call(b,'prepare',tenant='A',ids=['1'])['result']
        self.assertEqual(self.call(b,'export',request_id=rid)['error'],'denied')
        self.assertTrue(self.call(c,'approve',request_id=rid)['ok']); self.assertTrue(self.call(d,'approve',request_id=rid)['ok'])
        self.assertIn('private',self.call(b,'export',request_id=rid)['result'][0]); self.assertEqual(self.call(b,'export',request_id=rid)['error'],'denied')
    def test_revoked(self):
        self.s.fixture_revoke_session(self.a); self.assertEqual(self.read()['error'],'denied')
    def test_frozen(self):
        self.s.fixture_suspend('A'); self.assertEqual(self.read()['error'],'denied')
    def test_safe_error(self):
        with patch.object(self.s,'_log',side_effect=sqlite3.OperationalError('private error')):
            self.assertEqual(self.read(),{'ok':False,'error':'unavailable'})
        self.assertTrue(self.read()['ok'])
    def test_audit_extension(self):
        self.read(); self.assertTrue(verify_extension(self.s.audit(),self.anchor))
    def test_audit_rollback(self):
        self.read(); latest=self.s.checkpoint(); self.assertFalse(verify_extension(self.s.audit()[:-1],latest))
    def test_audit_tamper(self):
        self.read(); e=self.s.audit(); e[0]['reason']='modified'; self.assertFalse(verify_extension(e,self.anchor))
    def test_review_alerts(self):
        for _ in range(3): self.read(tenant='B')
        self.assertEqual(review_alerts(self.s.audit(),self.anchor),[{'actor':'alice','denied':3}]); self.assertTrue(self.read()['ok'])
    def test_unknown_not_alerted(self):
        for _ in range(5): self.read('invalid')
        self.assertEqual(review_alerts(self.s.audit(),self.anchor),[])
    def test_snapshot_roundtrip(self):
        self.read(); self.s.fixture_suspend('A'); b,d,a=self.snap(); r=inspect_snapshot(b,self.key,d,a)
        self.assertEqual(r['suspended_count'],1); self.assertEqual(r['audit_count'],a[0]); self.assertFalse(r['sessions_reactivated']); self.assertFalse(r['live_restore'])
    def test_snapshot_wrong_key(self):
        b,d,a=self.snap(); self.assertRaises(InvalidTag,inspect_snapshot,b,os.urandom(32),d,a)
    def test_snapshot_wrong_digest(self):
        b,d,a=self.snap(); self.assertRaises(ValueError,inspect_snapshot,b,self.key,'0'*64,a)
    def test_snapshot_authentication(self):
        b,d,a=self.snap(); b=b[:-1]+bytes([b[-1]^1]); self.assertRaises(InvalidTag,inspect_snapshot,b,self.key,hashlib.sha256(b).hexdigest(),a)
    def test_snapshot_wrong_anchor(self):
        b,d,a=self.snap(); self.assertRaises(ValueError,inspect_snapshot,b,self.key,d,(a[0],'0'*64))
    def test_snapshot_old_anchor(self):
        b,d,a=self.snap(); self.read(); self.assertRaises(ValueError,inspect_snapshot,b,self.key,d,self.s.checkpoint())
    def test_snapshot_corrupt_audit(self):
        with closing(sqlite3.connect(self.s.path)) as c, c: c.execute('DELETE FROM audit')
        self.assertRaises(ValueError,self.snap)
    def test_snapshot_size_limit(self):
        with patch('enterprise_recovery.LIMIT',1): self.assertRaises(ValueError,self.snap)
    def test_snapshot_nondestructive(self):
        b,d,a=self.snap(); inspect_snapshot(b,self.key,d,a); self.assertEqual(self.s.checkpoint(),a); self.assertTrue(self.read()['ok'])

if __name__=='__main__': unittest.main()
