"""Local synthetic-data research only. Trusted OS and operator required."""
import json
import secrets
import sqlite3
from enterprise_v34 import RetailStore
from enterprise_v32 import MAX_EVENTS, MAX_EVENT_BYTES, StrictGateway
from enterprise_sessions import Denied

PENDING_PER_ACTOR = 4
PENDING_PER_TENANT = 8

class AssuranceStore(RetailStore):
    """Same v34 database schema. Bounded request lifecycle and audit admission."""
    def _connect(self):
        c = super()._connect()
        try:
            c.execute('PRAGMA trusted_schema=OFF')
            c.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            if c.execute('PRAGMA trusted_schema').fetchone() != (0,) or not c.getconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE):
                raise RuntimeError('database protection unavailable')
            return c
        except BaseException:
            c.close()
            raise

    def _log(self, c, actor, action, result, reason, count=0):
        last = c.execute('SELECT coalesce(max(seq),0) FROM audit').fetchone()[0]
        if last >= MAX_EVENTS:
            raise Denied('audit capacity reached; offline operator review required')
        super()._log(c, actor, action, result, reason, count)
        size = c.execute('SELECT length(CAST(body AS BLOB)) FROM audit WHERE seq=?',(last+1,)).fetchone()[0]
        if not 0 < size <= MAX_EVENT_BYTES:
            raise Denied('audit event exceeds capacity')

    @staticmethod
    def _prune_requests(c, now):
        c.execute('DELETE FROM votes WHERE req IN (SELECT id FROM requests WHERE used=1 OR expiry<=?)',(now,))
        c.execute('DELETE FROM requests WHERE used=1 OR expiry<=?',(now,))

    def prepare(self, credential, tenant, ids):
        def op(c, now, actor):
            selected = self._scope(c, actor, tenant, ids, 'exporter')
            self._prune_requests(c, now)
            user = c.execute('SELECT count(*) FROM requests WHERE actor=?',(actor,)).fetchone()[0]
            org = c.execute('SELECT count(*) FROM requests WHERE tenant=?',(tenant,)).fetchone()[0]
            if user >= PENDING_PER_ACTOR or org >= PENDING_PER_TENANT:
                raise Denied('pending request capacity reached')
            rid = secrets.token_hex(16)
            c.execute('INSERT INTO requests(id,actor,tenant,ids,expiry) VALUES(?,?,?,?,?)',
                      (rid,actor,tenant,json.dumps(selected),now+60))
            return rid
        return self._run(credential,'prepare',op)

    def fixture_maintenance(self):
        """Trusted offline operator; preserve audit history and active requests."""
        with self._tx() as c:
            now = self._now(c)
            self._prune_requests(c, now)
            c.execute('DELETE FROM sessions WHERE expiry<=?',(now,))
            self._log(c,'unknown','maintenance35','allow','expired state removed')


def gateway(store):
    if not isinstance(store, AssuranceStore):
        raise TypeError('v35 store required')
    return StrictGateway(store)
