"""Local, synthetic-only request boundary. No listener or real identity provider."""
import json
from enterprise_sessions import Denied, SessionStore

MAX_REQUEST = 4096


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate JSON member')
        obj[key] = value
    return obj


def _reject_constant(value):
    raise ValueError('nonstandard JSON number')


class Gateway:
    def __init__(self, store: SessionStore):
        self.store = store

    def dispatch(self, token, body):
        """Bounded JSON bytes and an independently supplied bearer credential.
        Returns only fixed error messages; fixture operations are not exposed.
        """
        try:
            if type(body) is not bytes or not 1 <= len(body) <= MAX_REQUEST:
                raise ValueError('invalid input')
            req = json.loads(body.decode('utf-8'), object_pairs_hook=_unique,
                             parse_constant=_reject_constant)
            if type(req) is not dict or type(req.get('action')) is not str:
                raise ValueError('invalid input')
            action = req['action']
            if action in ('read', 'prepare') and set(req) == {'action','tenant','ids'}:
                fn = self.store.read if action == 'read' else self.store.prepare
                args = (req['tenant'], req['ids'])
            elif action in ('approve','export') and set(req) == {'action','request_id'}:
                fn = self.store.approve if action == 'approve' else self.store.export
                args = (req['request_id'],)
            else:
                raise ValueError('invalid input')
        except (ValueError, RecursionError):
            return {'ok':False,'error':'invalid_request'}
        try:
            return {'ok':True,'result':fn(token,*args)}
        except Denied:
            return {'ok':False,'error':'denied'}
        except Exception:
            # Store commits before releasing results. Never expose raw exceptions.
            return {'ok':False,'error':'unavailable'}
