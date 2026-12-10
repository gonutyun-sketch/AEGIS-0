import unittest
from concurrent.futures import ThreadPoolExecutor
from enterprise_lab import Monitor, Denied, verify_audit

class Tests(unittest.TestCase):
    def setUp(self): self.t=0; self.m=Monitor(lambda:self.t)
    def test_masked(self): self.assertNotIn('private', self.m.request('alice','A',['1'])[0])
    def test_unknown(self): self.assertRaises(Denied,self.m.request,'unknown','A',['1'])
    def test_mfa(self): self.assertRaises(Denied,self.m.request,'unverified','A',['1'])
    def test_device(self): self.assertRaises(Denied,self.m.request,'unmanaged','A',['1'])
    def test_cross(self): self.assertRaises(Denied,self.m.request,'eve','A',['1'])
    def test_admin(self): self.assertRaises(Denied,self.m.request,'admin','A',['1'])
    def test_invalid_ids(self): self.assertRaises(Denied,self.m.request,'alice','A',['1','1'])
    def test_bad_type(self): self.assertRaises(Denied,self.m.request,'alice','A',[[]])
    def test_unknown_record(self): self.assertRaises(Denied,self.m.request,'alice','A',['99'])
    def test_export_denied(self): self.assertRaises(Denied,self.m.request,'bob','A',['1'],export=True)
    def test_duplicate_approval(self):
        for _ in range(2): self.m.approve('carol','bob','A',['1'])
        self.assertRaises(Denied,self.m.request,'bob','A',['1'],export=True)
    def approvals(self):
        for a in ('carol','dan'): self.m.approve(a,'bob','A',['1'])
    def test_export(self): self.approvals(); self.assertIn('private',self.m.request('bob','A',['1'],export=True)[0])
    def test_reuse(self):
        self.approvals(); self.m.request('bob','A',['1'],export=True); self.assertRaises(Denied,self.m.request,'bob','A',['1'],export=True)
    def test_scope_approval(self): self.approvals(); self.assertRaises(Denied,self.m.request,'bob','A',['2'],export=True)
    def test_expired(self): self.approvals(); self.t=60; self.assertRaises(Denied,self.m.request,'bob','A',['1'],export=True)
    def test_wrong_approver(self): self.assertRaises(Denied,self.m.approve,'alice','bob','A',['1'])
    def test_user_budget(self): self.m.request('alice','A',['0','1','2','3','4']); self.assertRaises(Denied,self.m.request,'alice','A',['5'])
    def test_tenant_budget(self):
        self.m=Monitor(lambda:self.t,user_limit=2,tenant_limit=2); self.m.request('alice','A',['1','2']); self.approvals(); self.assertRaises(Denied,self.m.request,'bob','A',['1'],export=True)
    def test_new_window(self): self.m.request('alice','A',['0','1','2','3','4']); self.t=60; self.assertTrue(self.m.request('alice','A',['5']))
    def test_quarantine(self):
        for _ in range(3): self.assertRaises(Denied,self.m.request,'alice','B',['1'])
        self.assertRaises(Denied,self.m.request,'alice','A',['1'])
    def test_concurrency(self):
        def attempt(i):
            try: self.m.request('alice','A',[str(i%20)]); return 1
            except Denied: return 0
        with ThreadPoolExecutor(max_workers=8) as pool: self.assertEqual(sum(pool.map(attempt,range(40))),5)
    def test_audit(self): self.m.request('alice','A',['1']); self.assertTrue(verify_audit(self.m.snapshot(),self.m.checkpoint()))
    def test_audit_tamper(self):
        self.m.request('alice','A',['1']); log=self.m.snapshot(); log[0]['count']=20; self.assertFalse(verify_audit(log,self.m.checkpoint()))
    def test_audit_truncate(self): self.m.request('alice','A',['1']); self.assertFalse(verify_audit([],self.m.checkpoint()))
    def test_bad_clock(self): self.t=-1; self.assertRaises(Denied,self.m.request,'alice','A',['1'])
    def test_invalid_action(self): self.assertRaises(Denied,self.m.request,'alice','A',['1'],export='yes')
    def test_audit_no_payload(self): self.m.request('alice','A',['1']); self.assertNotIn('DEMO-',str(self.m.snapshot()))

if __name__=='__main__': unittest.main()
