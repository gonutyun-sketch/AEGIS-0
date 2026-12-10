"""Local synthetic-data session and incident-response research module.
Not a network service. All fixture_* methods require a trusted local operator.
"""
import hashlib
import secrets
import re
from enterprise_store import Store, Denied, IDENTITIES

SESSION_SCHEMA = '''
CREATE TABLE IF NOT EXISTS sessions (
 digest TEXT PRIMARY KEY, actor TEXT NOT NULL, expiry INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS session_actor ON sessions(actor);
CREATE TABLE IF NOT EXISTS frozen (tenant TEXT PRIMARY KEY);
'''

class SessionStore(Store):
    """read/prepare/approve/export accept a session token, not a fixture name."""
    def __init__(self, path, clock=None):
        super().__init__(path, **({} if clock is None else {'clock': clock}))
        with self._tx() as c:
            # Schema DDL remains within the caller's transaction.
            for sql in SESSION_SCHEMA.split(';'):
                if sql.strip(): c.execute(sql)

    @staticmethod
    def _digest(token):
        if type(token) is not str or re.fullmatch(r'[0-9a-f]{64}', token) is None:
            raise Denied('session denied')
        return hashlib.sha256(token.encode('ascii')).hexdigest()

    def _identity(self,c,actor,role=None):
        ident=super()._identity(c,actor,role)
        if c.execute('SELECT 1 FROM frozen WHERE tenant=?',(ident.tenant,)).fetchone():
            raise Denied('tenant suspended')
        return ident

    def _resolve_actor(self,c,credential,now,action):
        if action=='fixture_revoke':
            # This inherited method is reserved to the trusted local operator.
            return credential
        row=c.execute('SELECT actor,expiry FROM sessions WHERE digest=?',
                      (self._digest(credential),)).fetchone()
        if row is None or now>=row[1]: raise Denied('session denied')
        self._identity(c,row[0])
        return row[0]

    def fixture_issue(self,actor,ttl=300):
        """Trusted operator simulates successful authentication; not an IdP."""
        if type(ttl) is not int or not 1<=ttl<=900:
            raise Denied('invalid session lifetime')
        token=secrets.token_hex(32)
        with self._tx() as c:
            now=self._now(c)
            self._identity(c,actor)
            c.execute('DELETE FROM sessions WHERE expiry<=?',(now,))
            if c.execute('SELECT count(*) FROM sessions WHERE actor=?',(actor,)).fetchone()[0]>=4:
                raise Denied('session limit')
            c.execute('INSERT INTO sessions VALUES(?,?,?)',(self._digest(token),actor,now+ttl))
            self._log(c,actor,'fixture_issue','allow','session issued')
        return token

    def fixture_revoke_session(self,token):
        """Trusted operator. Session revocation persists across restarts."""
        digest=self._digest(token)
        with self._tx() as c:
            self._now(c)
            row=c.execute('SELECT actor FROM sessions WHERE digest=?',(digest,)).fetchone()
            c.execute('DELETE FROM sessions WHERE digest=?',(digest,))
            self._log(c,row[0] if row else 'unknown','fixture_revoke_session','allow','session revoked')

    def fixture_suspend(self,tenant):
        """Trusted operator: suspend tenant, cancel pending exports and sessions atomically."""
        if type(tenant) is not str or tenant not in {i.tenant for i in IDENTITIES.values()}:
            raise Denied('invalid tenant')
        with self._tx() as c:
            self._now(c)
            c.execute('INSERT OR IGNORE INTO frozen VALUES(?)',(tenant,))
            c.execute('UPDATE requests SET used=1 WHERE tenant=? AND used=0',(tenant,))
            for name,ident in IDENTITIES.items():
                if ident.tenant==tenant:
                    c.execute('DELETE FROM sessions WHERE actor=?',(name,))
            self._log(c,'unknown','fixture_suspend','allow','tenant '+tenant+' suspended')

    def fixture_resume(self,tenant):
        """Trusted operator: explicit recovery; old sessions/requests remain invalid."""
        if type(tenant) is not str or tenant not in {i.tenant for i in IDENTITIES.values()}:
            raise Denied('invalid tenant')
        with self._tx() as c:
            self._now(c)
            c.execute('DELETE FROM frozen WHERE tenant=?',(tenant,))
            self._log(c,'unknown','fixture_resume','allow','tenant '+tenant+' resumed')
