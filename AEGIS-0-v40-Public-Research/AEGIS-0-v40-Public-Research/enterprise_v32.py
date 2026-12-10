"""Synthetic local lab only. No network listener, real accounts or remote administration."""
import contextlib
import json
import re
from collections import Counter
from enterprise_v31 import MFAStore, MFAGateway
from enterprise_gateway import MAX_REQUEST, _unique, _reject_constant
from enterprise_sessions import Denied
from enterprise_lab import IDENTITIES, verify_audit
from enterprise_recovery import _valid_anchor

MAX_EVENTS = 10_000
MAX_EVENT_BYTES = 4096
GLOBAL_ATTEMPTS = 12

class HardenedStore(MFAStore):
    """Shared login budget across fixture identities, including unknown identities."""
    _supports_v32 = True

    def __init__(self, path, key, mfa_key, clock=None):
        super().__init__(path, key, mfa_key, clock)
        with self._tx() as c:
            if not getattr(self, "_supports_v34", False) and c.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='retail_policy34'").fetchone():
                raise Denied("v34 database requires RetailStore")
            c.execute('CREATE TABLE IF NOT EXISTS global_budget32 (id INTEGER PRIMARY KEY CHECK(id=1), window INTEGER NOT NULL, count INTEGER NOT NULL CHECK(count>=0))')

    def _admit_login(self, c, now):
        window=now//60
        row=c.execute('SELECT window,count FROM global_budget32 WHERE id=1').fetchone()
        count=row[1] if row and row[0]==window else 0
        if count>=GLOBAL_ATTEMPTS:
            raise Denied('authentication denied')
        c.execute('INSERT OR REPLACE INTO global_budget32 VALUES(1,?,?)',(window,count+1))


def _parse(body):
    if type(body) is not bytes or not 1<=len(body)<=MAX_REQUEST:
        raise ValueError('invalid request')
    req=json.loads(body.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_reject_constant)
    if type(req) is not dict:
        raise ValueError('invalid request')
    return req


def _short(value, maximum):
    if type(value) is not str or not 1<=len(value)<=maximum:
        return False
    try: return len(value.encode('utf-8'))<=maximum
    except UnicodeError: return False


class StrictGateway(MFAGateway):
    """Only validated local request types reach authentication and policy code."""
    def login(self,body):
        try:
            req=_parse(body)
            if (set(req)!={'actor','password','otp'} or not _short(req['actor'],64)
                or not _short(req['password'],256) or not _short(req['otp'],8)
                or re.fullmatch(r'[0-9]{8}',req['otp']) is None):
                raise ValueError('invalid request')
        except (ValueError,RecursionError):
            return {'ok':False,'error':'invalid_request'}
        return super().login(body)

    def dispatch(self, token, body):
        try:
            req=_parse(body)
            action=req.get('action')
            if type(action) is not str: raise ValueError('invalid request')
            if action in ('read','prepare'):
                ids=req.get('ids')
                if (set(req)!={'action','tenant','ids'} or not _short(req['tenant'],16)
                    or type(ids) is not list or not 1<=len(ids)<=5
                    or any(not _short(i,3) for i in ids) or len(set(ids))!=len(ids)):
                    raise ValueError('invalid request')
            elif action in ('approve','export'):
                rid=req.get('request_id')
                if set(req)!={'action','request_id'} or type(rid) is not str or not re.fullmatch(r'[0-9a-f]{32}',rid):
                    raise ValueError('invalid request')
            elif action!='logout' or set(req)!={'action'}:
                raise ValueError('invalid request')
        except (ValueError,RecursionError):
            return {'ok':False,'error':'invalid_request'}
        return super().dispatch(token,body)


def verified_events(c, trusted_anchor):
    """Validate the exact audit checkpoint on the caller's consistent read snapshot."""
    if not _valid_anchor(trusted_anchor) or trusted_anchor[0]>MAX_EVENTS:
        raise ValueError('invalid checkpoint')
    count=c.execute('SELECT count(*) FROM audit').fetchone()[0]
    if count!=trusted_anchor[0] or count>MAX_EVENTS:
        raise ValueError('checkpoint count mismatch')
    if c.execute('SELECT 1 FROM audit WHERE length(CAST(body AS BLOB))>? LIMIT 1',(MAX_EVENT_BYTES,)).fetchone():
        raise ValueError('audit event too large')
    events=[]
    for seq, body in c.execute('SELECT seq,body FROM audit ORDER BY seq'):
        e=json.loads(body,object_pairs_hook=_unique,parse_constant=_reject_constant)
        if (type(e) is not dict or set(e)!={'seq','prev','actor','action','result','reason','count','hash'}
            or type(e['seq']) is not int or seq!=e['seq']
            or type(e['actor']) is not str or e['actor'] not in (*IDENTITIES,'unknown')
            or not _short(e['action'],80) or not _short(e['reason'],512)
            or type(e['result']) is not str or e['result'] not in ('allow','deny')
            or type(e['count']) is not int or e['count']<0):
            raise ValueError('invalid audit event')
        events.append(e)
    if not verify_audit(events,trusted_anchor):
        raise ValueError('audit checkpoint mismatch')
    return events


def operator_summary(store, trusted_anchor):
    """Local read-only review of an exact independently trusted checkpoint.
    No credentials, raw events, record contents or token hashes are returned.
    Later events require a separately approved newer checkpoint.
    """
    if not _valid_anchor(trusted_anchor) or trusted_anchor[0]>MAX_EVENTS:
        raise ValueError('invalid checkpoint')
    with contextlib.closing(store._connect()) as c:
        c.execute('PRAGMA query_only=ON')
        c.execute('BEGIN')
        events=verified_events(c, trusted_anchor)
        count=len(events)
        denied=Counter(e['action'] for e in events[-100:] if e['result']=='deny')
        # Fixed-size operational summary; operator-only, never a gateway action.
        return {'verified_events':count,'recent_events':min(count,100),
                'recent_denied':sum(denied.values()),
                'login_denied':denied['login31'],
                'access_denied':sum(denied[a] for a in ('read','prepare','approve','export')),
                'checkpoint':list(trusted_anchor)}
