from contextlib import closing
import json, secrets, sqlite3, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
from enterprise_v30 import IntegratedStore, IntegratedGateway, Denied, IDENTITIES
from enterprise_recovery import seal_snapshot, inspect_snapshot

class IntegratedTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'demo.sqlite'; self.key=secrets.token_bytes(32); self.now=100
        self.s=IntegratedStore(self.path,self.key,lambda:self.now); self.g=IntegratedGateway(self.s)
        self.passwords={a:secrets.token_hex(16) for a,i in IDENTITIES.items() if i.mfa and i.managed}
        self.s.fixture_provision(self.passwords)
    def login(self,a):
        return self.s.login(a,self.passwords[a])
    def call(self,token,action,**kwargs):
        return self.g.dispatch(token,json.dumps(dict(action=action,**kwargs)).encode())
    def read(self,token,tenant='A',ids=None):
        return self.call(token,'read',tenant=tenant,ids=ids or ['1'])
    def test_login_boundary(self):
        resp=self.g.login(json.dumps(dict(actor='alice',password=self.passwords['alice'])).encode()); self.assertTrue(resp['ok']); self.assertTrue(self.read(resp['token'])['ok'])
    def test_wrong_password(self):
        self.assertRaises(Denied,self.s.login,'alice','not-the-password-1234')
    def test_unknown_account(self):
        self.assertRaises(Denied,self.s.login,'nobody','not-the-password-1234')
    def test_mock_issue_disabled(self):
        self.assertRaises(Denied,self.s.fixture_issue,'alice')
    def test_duplicate_json(self):
        self.assertEqual(self.g.login(b'{"actor":"alice","actor":"bob","password":"bad"}')['error'],'invalid_request')
    def test_no_plaintext_record_or_password(self):
        raw=self.path.read_bytes(); self.assertNotIn(b'DEMO-A-1',raw); self.assertNotIn(self.passwords['alice'].encode(),raw)
    def test_masked_read(self):
        self.assertEqual(self.read(self.login('alice'))['result'],[{'id':'1','status':'synthetic'}])
    def test_cross_tenant(self):
        self.assertEqual(self.read(self.login('alice'),'B')['error'],'denied')
    def test_admin_denied(self):
        self.assertEqual(self.read(self.login('admin'))['error'],'denied')
    def test_record_tamper(self):
        token=self.login('alice')
        with closing(sqlite3.connect(self.path)) as c, c: c.execute("UPDATE records30 SET payload=zeroblob(length(payload)) WHERE tenant='A' AND id='1'")
        self.assertEqual(self.read(token)['error'],'denied')
    def test_record_binding(self):
        token=self.login('alice')
        with closing(sqlite3.connect(self.path)) as c, c: c.execute("UPDATE records30 SET (nonce,payload)=(SELECT nonce,payload FROM records30 WHERE tenant='B' AND id='1') WHERE tenant='A' AND id='1'")
        self.assertEqual(self.read(token)['error'],'denied')
    def test_missing_record(self):
        token=self.login('alice')
        with closing(sqlite3.connect(self.path)) as c, c: c.execute("DELETE FROM records30 WHERE tenant='A' AND id='1'")
        self.assertEqual(self.read(token)['error'],'denied')
    def test_wrong_key(self):
        self.assertRaises(InvalidTag,IntegratedStore,self.path,secrets.token_bytes(32))
    def test_reopen(self):
        token=self.login('alice'); s=IntegratedStore(self.path,self.key,lambda:self.now); self.assertEqual(s.read(token,'A',['1'])[0]['status'],'synthetic')
    def test_no_reprovision(self):
        self.assertRaises(Denied,self.s.fixture_provision,self.passwords)
    def test_export_flow(self):
        b,c,d=(self.login(a) for a in ('bob','carol','dan')); r=self.call(b,'prepare',tenant='A',ids=['1'])['result']
        self.assertEqual(self.call(b,'export',request_id=r)['error'],'denied'); self.assertTrue(self.call(c,'approve',request_id=r)['ok']); self.assertTrue(self.call(d,'approve',request_id=r)['ok']); self.assertEqual(self.call(b,'export',request_id=r)['result'][0]['private'],'DEMO-A-1'); self.assertEqual(self.call(b,'export',request_id=r)['error'],'denied')
    def test_suspend(self):
        t=self.login('alice'); self.s.fixture_suspend('A'); self.assertEqual(self.read(t)['error'],'denied'); self.assertRaises(Denied,self.login,'alice'); self.s.fixture_resume('A'); self.assertEqual(self.read(t)['error'],'denied')
    def test_audit_failure(self):
        t=self.login('alice')
        with patch.object(self.s,'_log',side_effect=sqlite3.OperationalError): self.assertEqual(self.read(t)['error'],'unavailable')
        self.assertTrue(self.read(t)['ok'])
    def test_login_budget(self):
        for _ in range(12): self.assertRaises(Denied,self.s.login,'nobody','not-the-password-1234')
        s=IntegratedStore(self.path,self.key,lambda:self.now); self.assertRaises(Denied,s.login,'alice',self.passwords['alice']); self.now=120; self.assertTrue(s.login('alice',self.passwords['alice']))
    def test_backup_inspection(self):
        self.read(self.login('alice')); key=secrets.token_bytes(32); blob,digest,anchor=seal_snapshot(self.s,key,self.s.checkpoint()); result=inspect_snapshot(blob,key,digest,anchor); self.assertFalse(result['sessions_reactivated']); self.assertEqual(result['audit_count'],anchor[0])
    def test_unprovisioned(self):
        s=IntegratedStore(self.path.parent/'fresh.sqlite',self.key,lambda:self.now); self.assertRaises(Denied,s.login,'alice',self.passwords['alice']); self.assertRaises(Denied,s.read,'x','A',['1'])

if __name__=='__main__': unittest.main()
