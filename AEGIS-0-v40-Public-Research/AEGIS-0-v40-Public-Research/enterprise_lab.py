"""Offline synthetic-only reference monitor; not a production identity provider."""
from dataclasses import dataclass
from collections import defaultdict
from threading import RLock
import hashlib, hmac, json, time

@dataclass(frozen=True)
class Identity:
    user: str
    tenant: str
    role: str
    mfa: bool = True
    managed: bool = True

# Trusted test fixtures, not user-supplied claims or real identity credentials.
IDENTITIES = {
    'alice': Identity('alice','A','reader'),
    'bob': Identity('bob','A','exporter'),
    'carol': Identity('carol','A','approver'),
    'dan': Identity('dan','A','approver'),
    'eve': Identity('eve','B','reader'),
    'unverified': Identity('unverified','A','reader',False),
    'unmanaged': Identity('unmanaged','A','reader',True,False),
    'admin': Identity('admin','A','admin'),
}
# No real personal data. No file, network, database or vault access.
RECORDS = {t: {str(i): {'id':str(i),'status':'synthetic','private':f'DEMO-{t}-{i}'} for i in range(20)} for t in ('A','B')}

class Denied(Exception): pass

class Monitor:
    def __init__(self, clock=time.monotonic, *, user_limit=5, tenant_limit=10):
        if type(user_limit) is not int or type(tenant_limit) is not int or not 1 <= user_limit <= tenant_limit <= 1000:
            raise ValueError('invalid budgets')
        self._lock=RLock(); self._clock=clock; self._start=clock(); self._last=self._start
        self._user_limit=user_limit; self._tenant_limit=tenant_limit
        self._usage=defaultdict(int); self._tenant_usage=defaultdict(int)
        self._failures=defaultdict(int); self._blocked=set(); self._approvals={}; self._events=[]
    def _now(self):
        n=self._clock()
        if not isinstance(n,(int,float)) or not self._last <= n < float('inf'):
            raise Denied('clock failure')
        self._last=n; return n
    def _log(self, actor, action, result, reason, count=0):
        prev=self._events[-1]['hash'] if self._events else '0'*64
        body={'seq':len(self._events)+1,'prev':prev,'actor':actor,'action':action,'result':result,'reason':reason,'count':count}
        body['hash']=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        self._events.append(body)
    def snapshot(self):
        with self._lock: return [e.copy() for e in self._events]
    def checkpoint(self):
        with self._lock: return len(self._events),self._events[-1]['hash'] if self._events else '0'*64
    def _identity(self, actor):
        ident=IDENTITIES.get(actor) if type(actor) is str else None
        if not ident or not ident.mfa or not ident.managed: raise Denied('untrusted identity')
        if actor in self._blocked: raise Denied('quarantined')
        return ident
    def _scope(self, actor, tenant, ids, *, role):
        ident=self._identity(actor)
        if ident.role != role or type(tenant) is not str or tenant!=ident.tenant: raise Denied('scope denied')
        if type(ids) not in (list,tuple) or not 1<=len(ids)<=5 or any(type(i) is not str or len(i)>3 for i in ids): raise Denied('invalid request')
        ids=tuple(ids)
        if len(set(ids))!=len(ids) or any(i not in RECORDS[tenant] for i in ids): raise Denied('invalid request')
        return ident,ids
    def _deny(self, actor, action, exc):
        name=actor if type(actor) is str and actor in IDENTITIES else 'unknown'
        if name!='unknown':
            self._failures[name]+=1
            if self._failures[name]>=3: self._blocked.add(name)
        self._log(name,action,'deny',str(exc))
        raise exc
    def approve(self, approver, requester, tenant, ids):
        with self._lock:
            try:
                now=self._now(); a=self._identity(approver); r,ids=self._scope(requester,tenant,ids,role='exporter')
                if a.role!='approver' or a.tenant!=r.tenant or a.user==r.user: raise Denied('approval scope denied')
                key=(r.user,tenant,ids); votes=self._approvals.get(key,{})
                votes={k:v for k,v in votes.items() if v>now}; votes[a.user]=now+60; self._approvals[key]=votes
                self._log(a.user,'approve','allow','recorded'); return len(votes)
            except Denied as exc: self._deny(approver,'approve',exc)
    def request(self, actor, tenant, ids, *, export=False):
        action='export' if export is True else 'read'
        with self._lock:
            try:
                if type(export) is not bool: raise Denied('invalid action')
                now=self._now(); ident,ids=self._scope(actor,tenant,ids,role='exporter' if export else 'reader')
                window=int((now-self._start)//60); key=(actor,window); tk=(tenant,window)
                if self._usage[key]+len(ids)>self._user_limit or self._tenant_usage[tk]+len(ids)>self._tenant_limit: raise Denied('budget exceeded')
                if export:
                    approval=(actor,tenant,ids); votes=self._approvals.get(approval,{})
                    valid=[a for a,expiry in votes.items() if expiry>now and a not in self._blocked]
                    if len(valid)<2: raise Denied('two approvals required')
                result=[dict(RECORDS[tenant][i]) if export else {k:v for k,v in RECORDS[tenant][i].items() if k!='private'} for i in ids]
                # Charge and audit before returning data; approvals single use.
                self._log(actor,action,'allow','authorized',len(ids)); self._usage[key]+=len(ids); self._tenant_usage[tk]+=len(ids)
                if export: del self._approvals[approval]
                return result
            except Denied as exc: self._deny(actor,action,exc)

def verify_audit(events, checkpoint):
    """Checkpoint must be independently trusted; unkeyed chain alone is insufficient."""
    try:
        if type(events) is not list or len(events)!=checkpoint[0]: return False
        prev='0'*64
        for i,event in enumerate(events,1):
            body=dict(event); digest=body.pop('hash');
            if body['seq']!=i or body['prev']!=prev: return False
            expected=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
            if not hmac.compare_digest(expected,digest): return False
            prev=digest
        return hmac.compare_digest(prev,checkpoint[1])
    except (TypeError,ValueError,KeyError,IndexError,AttributeError): return False

if __name__=='__main__':
    m=Monitor(); print('SYNTHETIC ONLY: masked read:',m.request('alice','A',['1']))
    try: m.request('eve','A',['1'])
    except Denied as e: print('Cross-tenant request blocked:',e)
    m.approve('carol','bob','A',['2']); m.approve('dan','bob','A',['2']); print('Approved synthetic export:',m.request('bob','A',['2'],export=True))
    print('Audit verification:',verify_audit(m.snapshot(),m.checkpoint()))
