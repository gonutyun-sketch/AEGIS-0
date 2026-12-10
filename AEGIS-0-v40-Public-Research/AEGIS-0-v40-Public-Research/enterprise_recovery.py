"""Local synthetic policy DB snapshot, audit anchor and operator review.
Snapshot recovery is a drill, not restoration of a live service.
"""
import contextlib
import hashlib
import hmac
import json
import os
import sqlite3
from collections import Counter
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from enterprise_lab import verify_audit, IDENTITIES

MAGIC = b'AEGIS22-SQLITE\x00'
LIMIT = 16 * 1024 * 1024


def _events(c):
    return [json.loads(body) for (body,) in c.execute('SELECT body FROM audit ORDER BY seq')]


def _anchor(events):
    return (len(events), events[-1]['hash'] if events else '0'*64)


def _valid_anchor(anchor):
    return (type(anchor) in (tuple,list) and len(anchor)==2 and type(anchor[0]) is int
            and anchor[0]>=0 and type(anchor[1]) is str and len(anchor[1])==64
            and all(x in '0123456789abcdef' for x in anchor[1]))


def verify_extension(events, trusted_anchor):
    """Require a trusted old prefix plus a valid full chain. New suffix is not signed."""
    try:
        if not _valid_anchor(trusted_anchor) or len(events)<trusted_anchor[0]:
            return False
        return (verify_audit(events[:trusted_anchor[0]],trusted_anchor)
                and verify_audit(events,_anchor(events)))
    except (TypeError, KeyError, IndexError, AttributeError):
        return False


def review_alerts(events, trusted_anchor, threshold=3):
    """Review the last 100 audited events; no automatic suspension."""
    if type(threshold) is not int or not 1<=threshold<=100:
        raise ValueError('invalid threshold')
    if not verify_extension(events,trusted_anchor):
        raise ValueError('audit chain rejected')
    denied=Counter(e['actor'] for e in events[-100:]
                   if e['result']=='deny' and e['actor'] in IDENTITIES)
    return [{'actor':actor,'denied':n} for actor,n in sorted(denied.items()) if n>=threshold]


def _key(key):
    if type(key) is not bytes or len(key)!=32:
        raise ValueError('32-byte snapshot key required')
    return key


def seal_snapshot(store, key, trusted_anchor):
    """Consistent SQLite snapshot into memory, verified before encryption.
    Keep the returned digest and key in separate trusted locations.
    """
    _key(key)
    with contextlib.closing(store._connect()) as src, contextlib.closing(sqlite3.connect(':memory:')) as dst:
        src.execute('BEGIN')
        size=src.execute('PRAGMA page_count').fetchone()[0]*src.execute('PRAGMA page_size').fetchone()[0]
        if not 0<size<=LIMIT:
            raise ValueError('snapshot exceeds lab limit')
        src.backup(dst)
        src.rollback()
        events=_events(dst)
        if not verify_extension(events,trusted_anchor):
            raise ValueError('audit chain rejected')
        raw=dst.serialize()
        if len(raw)>LIMIT:
            raise ValueError('snapshot exceeds lab limit')
    nonce=os.urandom(12)
    blob=MAGIC+nonce+AESGCM(key).encrypt(nonce,raw,MAGIC)
    return blob, hashlib.sha256(blob).hexdigest(), _anchor(events)


def inspect_snapshot(blob,key,trusted_digest,trusted_anchor):
    """Read-only in-memory recovery drill; never reactivates stored sessions."""
    _key(key)
    if (type(blob) is not bytes or not len(MAGIC)+28<len(blob)<=LIMIT+len(MAGIC)+28
            or not blob.startswith(MAGIC) or type(trusted_digest) is not str
            or len(trusted_digest)!=64 or any(c not in '0123456789abcdef' for c in trusted_digest)
            or not hmac.compare_digest(hashlib.sha256(blob).hexdigest(),trusted_digest)
            or not _valid_anchor(trusted_anchor)):
        raise ValueError('snapshot trust check failed')
    raw=AESGCM(key).decrypt(blob[len(MAGIC):len(MAGIC)+12],blob[len(MAGIC)+12:],MAGIC)
    with contextlib.closing(sqlite3.connect(':memory:')) as dst:
        dst.deserialize(raw)
        dst.execute('PRAGMA trusted_schema=OFF')
        dst.execute('PRAGMA query_only=ON')
        if dst.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:
            raise ValueError('snapshot integrity check failed')
        if dst.execute('PRAGMA foreign_key_check').fetchone() is not None:
            raise ValueError('snapshot foreign key check failed')
        events=_events(dst)
        if not verify_audit(events,trusted_anchor):
            raise ValueError('snapshot audit anchor mismatch')
        return {'audit_count':len(events),'revoked_count':dst.execute('SELECT count(*) FROM revoked').fetchone()[0],
                'suspended_count':dst.execute('SELECT count(*) FROM frozen').fetchone()[0],
                'sessions_reactivated':False,'live_restore':False}
