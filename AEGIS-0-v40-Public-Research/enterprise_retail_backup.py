"""Strict offline snapshot assurance for the synthetic v34 policy database.
No live restoration, network exposure or automatic trust establishment.
"""
import contextlib
import hashlib
import hmac
import json
import secrets
import sqlite3
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from enterprise_recovery import LIMIT, _key, _valid_anchor
from enterprise_v32 import verified_events

MAGIC = b'AEGIS34-STRICT\x00'
# Derived from a freshly initialized v34 database, not from the input being verified.
SCHEMA_DIGEST = 'c68728d6dab29ab47560186d42dd94c1501349e027607bfd0e5e715bb44b702c'


def _check(c, anchor):
    c.execute('PRAGMA trusted_schema=OFF')
    c.execute('PRAGMA query_only=ON')
    rows = c.execute('SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name').fetchall()
    digest = hashlib.sha256(json.dumps(rows,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()
    if not hmac.compare_digest(digest, SCHEMA_DIGEST):
        raise ValueError('unsupported database schema')
    if c.execute('PRAGMA integrity_check(1)').fetchall() != [('ok',)]:
        raise ValueError('database integrity check failed')
    if c.execute('PRAGMA foreign_key_check').fetchone() is not None:
        raise ValueError('database foreign key check failed')
    rows = c.execute("SELECT tenant,paused FROM retail_policy34 ORDER BY tenant").fetchall()
    if len(rows)!=2 or [r[0] for r in rows]!=["A","B"] or any(r[1] not in (0,1) for r in rows):
        raise ValueError("retail policy invalid")
    events = verified_events(c, anchor)
    return {'audit_count':len(events), 'schema_verified':True,
            'sessions_reactivated':False, 'live_restore':False}


def _aad(anchor):
    if not _valid_anchor(anchor):
        raise ValueError('invalid trusted checkpoint')
    return MAGIC + json.dumps(list(anchor),separators=(',',':')).encode('ascii')


def seal_strict(store, key, trusted_anchor):
    """Seal only the exact approved audit state; caller must retain independent digest."""
    _key(key)
    aad = _aad(trusted_anchor)
    with contextlib.closing(store._connect()) as src, contextlib.closing(sqlite3.connect(':memory:')) as dst:
        src.execute('PRAGMA query_only=ON')
        src.execute('PRAGMA trusted_schema=OFF')
        src.execute('BEGIN')
        size = src.execute('PRAGMA page_count').fetchone()[0]*src.execute('PRAGMA page_size').fetchone()[0]
        if not 0 < size <= LIMIT:
            raise ValueError('snapshot size rejected')
        src.backup(dst)
        src.rollback()
        _check(dst, trusted_anchor)
        raw = dst.serialize()
        if not 0 < len(raw) <= LIMIT:
            raise ValueError('snapshot size rejected')
    nonce = secrets.token_bytes(12)
    blob = MAGIC + nonce + AESGCM(key).encrypt(nonce, raw, aad)
    return blob, hashlib.sha256(blob).hexdigest()


def inspect_strict(blob, key, trusted_digest, trusted_anchor):
    """Authenticated read-only drill. Never writes the DB or reactivates sessions."""
    _key(key)
    aad = _aad(trusted_anchor)
    if (type(blob) is not bytes or not len(MAGIC)+28 < len(blob) <= LIMIT+len(MAGIC)+28
            or not blob.startswith(MAGIC) or type(trusted_digest) is not str
            or len(trusted_digest)!=64 or any(x not in '0123456789abcdef' for x in trusted_digest)
            or not hmac.compare_digest(hashlib.sha256(blob).hexdigest(),trusted_digest)):
        raise ValueError('snapshot trust check failed')
    raw = AESGCM(key).decrypt(blob[len(MAGIC):len(MAGIC)+12], blob[len(MAGIC)+12:], aad)
    with contextlib.closing(sqlite3.connect(':memory:')) as dst:
        dst.deserialize(raw)
        return _check(dst, trusted_anchor)
