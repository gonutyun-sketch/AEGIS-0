"""Local synthetic-only demonstration; no network, secrets printed or persistent output."""
import json
import secrets
import tempfile
from pathlib import Path
from enterprise_lab import IDENTITIES
from enterprise_v31 import _totp
from enterprise_v35 import AssuranceStore, gateway
from enterprise_retail_backup import seal_strict, inspect_strict
from enterprise_v32 import operator_summary


def main():
    now = 120
    with tempfile.TemporaryDirectory() as folder:
        record_key, mfa_key, backup_key = (secrets.token_bytes(32) for _ in range(3))
        store = AssuranceStore(Path(folder) / 'synthetic.sqlite', record_key, mfa_key, lambda: now)
        api = gateway(store)
        passwords = {a: secrets.token_hex(16) for a, i in IDENTITIES.items() if i.mfa and i.managed}
        seeds = {a: secrets.token_bytes(32) for a in passwords}
        store.fixture_provision(passwords, seeds)

        def login(actor):
            return api.login(json.dumps({'actor': actor, 'password': passwords[actor],
                                        'otp': _totp(seeds[actor], now).decode()}).encode())

        def call(token, action, **kwargs):
            return api.dispatch(token, json.dumps({'action': action, **kwargs}).encode())

        alice = login('alice')['token']
        assert call(alice, 'read', tenant='A', ids=['1'])['result'] == [{'id': '1', 'status': 'synthetic'}]
        print('PASS: MFA and masked read')
        assert not login('alice')['ok']
        print('PASS: OTP replay rejected')
        assert not call(alice, 'read', tenant='B', ids=['1'])['ok']
        print('PASS: cross-tenant access rejected')
        bob, carol, dan = (login(a)['token'] for a in ('bob', 'carol', 'dan'))
        rid = call(bob, 'prepare', tenant='A', ids=['1'])['result']
        assert not call(bob, 'export', request_id=rid)['ok']
        assert call(carol, 'approve', request_id=rid)['ok']
        assert call(dan, 'approve', request_id=rid)['ok']
        assert call(bob, 'export', request_id=rid)['ok']
        print('PASS: two-person approved export')
        store.fixture_set_export_pause('A', True)
        assert not call(bob, 'prepare', tenant='A', ids=['2'])['ok']
        assert call(alice, 'read', tenant='A', ids=['2'])['ok']
        print('PASS: selective export pause')
        assert call(alice, 'logout')['ok']
        assert not call(alice, 'read', tenant='A', ids=['1'])['ok']
        print('PASS: revoked session rejected')
        # The lab creates an anchor from its own state. Real anchors must be independently trusted.
        anchor = store.checkpoint()
        blob, digest = seal_strict(store, backup_key, anchor)
        result = inspect_strict(blob, backup_key, digest, anchor)
        assert result['schema_verified'] and not result['live_restore']
        assert operator_summary(store, anchor)['verified_events'] == anchor[0]
        print('PASS: exact-checkpoint backup inspection and audit summary')


if __name__ == '__main__':
    main()
