"""Offline synthetic retail data policy. Trusted local operator; no network API."""
from enterprise_v32 import HardenedStore
from enterprise_sessions import Denied
from enterprise_lab import IDENTITIES

# Small fixture-scale limits, not recommended real enterprise defaults.
DAY=86400
ACTOR_DAILY=8
TENANT_DAILY=12
SCHEMA34=(
    'CREATE TABLE retail_policy34 (tenant TEXT PRIMARY KEY, paused INTEGER NOT NULL CHECK(paused IN (0,1)))',
    'CREATE TABLE exposure34 (actor TEXT NOT NULL, tenant TEXT NOT NULL, ts INTEGER NOT NULL, count INTEGER NOT NULL CHECK(count BETWEEN 1 AND 5))',
    'CREATE INDEX exposure34_time ON exposure34(ts)',
)

class RetailStore(HardenedStore):
    _supports_v34=True
    def __init__(self,path,key,mfa_key,clock=None):
        super().__init__(path,key,mfa_key,clock)
        with self._tx() as c:
            existing=c.execute("SELECT 1 FROM sqlite_schema WHERE name='retail_policy34'").fetchone()
            if not existing:
                if c.execute('SELECT 1 FROM audit LIMIT 1').fetchone() or c.execute('SELECT 1 FROM setup30').fetchone():
                    raise Denied('fresh v34 database required')
                for sql in SCHEMA34: c.execute(sql)
                c.executemany('INSERT INTO retail_policy34 VALUES(?,0)',[(t,) for t in sorted({i.tenant for i in IDENTITIES.values()})])
            rows=c.execute('SELECT tenant,paused FROM retail_policy34 ORDER BY tenant').fetchall()
            if [r[0] for r in rows]!=sorted({i.tenant for i in IDENTITIES.values()}) or any(r[1] not in (0,1) for r in rows):
                raise Denied('retail policy unavailable')

    def _scope(self,c,actor,tenant,ids,role):
        selected=super()._scope(c,actor,tenant,ids,role)
        if role=='exporter':
            row=c.execute('SELECT paused FROM retail_policy34 WHERE tenant=?',(tenant,)).fetchone()
            if row is None or row[0]!=0: raise Denied('private export suspended')
        return selected

    def _charge(self,c,actor,tenant,n,now):
        # Called within the same transaction as authorization and data return.
        super()._charge(c,actor,tenant,n,now)
        c.execute('DELETE FROM exposure34 WHERE ts<=?',(now-DAY,))
        user=c.execute('SELECT coalesce(sum(count),0) FROM exposure34 WHERE actor=?',(actor,)).fetchone()[0]
        org=c.execute('SELECT coalesce(sum(count),0) FROM exposure34 WHERE tenant=?',(tenant,)).fetchone()[0]
        if user+n>ACTOR_DAILY or org+n>TENANT_DAILY:
            raise Denied('daily exposure budget exceeded')
        c.execute('INSERT INTO exposure34 VALUES(?,?,?,?)',(actor,tenant,now,n))

    def fixture_set_export_pause(self,tenant,paused):
        """Trusted local operator only. Pending exports never revive on resumption."""
        if type(tenant) is not str or tenant not in {i.tenant for i in IDENTITIES.values()} or type(paused) is not bool:
            raise Denied('invalid retail policy')
        with self._tx() as c:
            self._now(c)
            if c.execute('UPDATE retail_policy34 SET paused=? WHERE tenant=?',(int(paused),tenant)).rowcount!=1:
                raise Denied('retail policy unavailable')
            if paused:
                c.execute('UPDATE requests SET used=1 WHERE tenant=? AND used=0',(tenant,))
            self._log(c,'unknown','export_pause34','allow','export paused' if paused else 'export resumed')
