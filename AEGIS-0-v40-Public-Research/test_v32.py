import contextlib
import json
import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from enterprise_v31 import MFAStore, _totp
from enterprise_v32 import HardenedStore, StrictGateway, operator_summary
from enterprise_sessions import Denied, IDENTITIES

class HardeningTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.path=Path(d.name)/'lab.sqlite'; self.now=120
        self.key=secrets.token_bytes(32); self.mfa=secrets.token_bytes(32)
        self.s=self.reopen(); self.g=StrictGateway(self.s)
        self.passwords={a:secrets.token_hex(16) for a,i in IDENTITIES.items() if i.mfa and i.managed}
        self.seeds={a:secrets.token_bytes(32) for a in self.passwords}
        self.s.fixture_provision(self.passwords,self.seeds)
    def reopen(self): return HardenedStore(self.path,self.key,self.mfa,lambda:self.now)
    def login(self,a='alice',store=None): return (store or self.s).login(a,self.passwords[a],_totp(self.seeds[a],self.now).decode())
    def request(self,body,token='invalid'): return self.g.dispatch(token,json.dumps(body).encode())
    def test_shared_budget_persistent(self):
        for a in ('alice','bob','carol'):
            for _ in range(4):
                with self.assertRaises(Denied): self.s.login(a,'wrong-password-for-test', '00000000')
        with patch('enterprise_v31._hash',side_effect=AssertionError('must not derive key')):
            with self.assertRaises(Denied): self.login('eve',self.reopen())
        self.now+=60; self.assertTrue(self.login('eve',self.reopen()))
    def test_concurrent_global_budget(self):
        # Smaller cap to test atomic admission without unnecessary KDF work.
        with patch('enterprise_v32.GLOBAL_ATTEMPTS',1):
            def try_login(a):
                try: return bool(self.login(a))
                except Denied: return False
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertEqual(sum(pool.map(try_login,['alice','eve'])),1)
    def test_global_budget_rollback_on_audit_failure(self):
        with patch('enterprise_v32.GLOBAL_ATTEMPTS',1):
            with patch.object(self.s,'_log',side_effect=sqlite3.OperationalError):
                with self.assertRaises(sqlite3.OperationalError): self.login()
            self.assertTrue(self.login())
    def test_old_class_rejected(self):
        with self.assertRaises(Denied): MFAStore(self.path,self.key,self.mfa,lambda:self.now)
    def test_strict_request_types(self):
        for ids in ([], ['1','1'], [True], [None], [{'id':'1'}], ['1234'], ['\ud800']):
            with self.subTest(ids=ids): self.assertEqual(self.request({'action':'read','tenant':'A','ids':ids})['error'],'invalid_request')
    def test_strict_login_types(self):
        for field,value in (('actor',[]),('password',True),('otp',12345678),('actor','\ud800')):
            data={'actor':'alice','password':self.passwords['alice'],'otp':'12345678'}; data[field]=value
            self.assertEqual(self.g.login(json.dumps(data).encode())['error'],'invalid_request')
    def test_strict_approval_and_operator_boundary(self):
        for data in ({'action':'approve','request_id':'g'*32},{'action':'operator_summary'},{'action':'fixture_suspend','tenant':'A'}):
            self.assertEqual(self.request(data)['error'],'invalid_request')
    def test_normal_flow(self):
        a=self.login(); self.assertEqual(self.request({'action':'read','tenant':'A','ids':['1']},a),{'ok':True,'result':[{'id':'1','status':'synthetic'}]})
        self.assertEqual(self.request({'action':'read','tenant':'B','ids':['1']},a)['error'],'denied')
    def test_summary_verified_and_redacted(self):
        a=self.login(); self.request({'action':'read','tenant':'B','ids':['1']},a)
        anchor=self.s.checkpoint(); r=operator_summary(self.s,anchor)
        self.assertEqual(r['verified_events'],anchor[0]); self.assertEqual(r['access_denied'],1)
        self.assertNotIn('alice',json.dumps(r)); self.assertNotIn(a,json.dumps(r)); self.assertEqual(self.s.checkpoint(),anchor)
    def test_summary_rejects_stale_anchor(self):
        anchor=self.s.checkpoint(); self.login()
        self.assertRaises(ValueError,operator_summary,self.s,anchor)
    def test_summary_rejects_tampered_event(self):
        anchor=self.s.checkpoint()
        with contextlib.closing(sqlite3.connect(self.path)) as c,c:
            body=json.loads(c.execute('SELECT body FROM audit WHERE seq=1').fetchone()[0]); body['reason']='changed'
            c.execute('UPDATE audit SET body=? WHERE seq=1',(json.dumps(body),))
        self.assertRaises(ValueError,operator_summary,self.s,anchor)
    def test_summary_rejects_oversized_event(self):
        anchor=self.s.checkpoint()
        with patch('enterprise_v32.MAX_EVENT_BYTES',1): self.assertRaises(ValueError,operator_summary,self.s,anchor)
    def test_summary_rejects_oversized_chain(self):
        with patch('enterprise_v32.MAX_EVENTS',0): self.assertRaises(ValueError,operator_summary,self.s,self.s.checkpoint())
    def test_summary_rejects_invalid_anchor(self):
        self.assertRaises(ValueError,operator_summary,self.s,(True,'0'*64))

if __name__=='__main__': unittest.main()
