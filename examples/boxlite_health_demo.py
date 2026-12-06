"""Actual BoxLite health demonstration under synthetic authority.

No production authorization calls or credentials. Network access is needed
for the fixed health GET and potentially the pinned runtime image pull.
"""
import base64
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from importlib.metadata import version

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sentinel_toolkit.adapters.boxlite.supervisor import SupervisedBoxLiteHealthAdapter
from sentinel_toolkit.enforcement.sqlite_store import SQLiteReplayStore
from sentinel_toolkit.errors import AuthorizationBlocked
from sentinel_toolkit.verification.verifier import TrustConfig, verify_response
from local_authority_demo import WORKER, ACTION, context, signed_decision, require

IMAGE = 'python@sha256:3c5426211a36454d7a58b31e306cfefaac2c63b016e9f1a067b652ec602a4d15'


def expect_blocked(operation):
    try:
        operation()
    except AuthorizationBlocked:
        return
    raise RuntimeError('Expected authorization rejection')


def main():
    require(version('boxlite') == '0.16.1', 'Expected BoxLite 0.16.1')
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw,
                                           serialization.PublicFormat.Raw)
    trust = TrustConfig(worker_id=WORKER,
                        public_key_b64=base64.b64encode(public).decode('ascii'))
    with TemporaryDirectory(prefix='sentinel-boxlite-demo-') as directory:
        database = Path(directory) / 'replay.sqlite3'
        SQLiteReplayStore.initialize(database)

        def adapter():
            return SupervisedBoxLiteHealthAdapter(
                trust=trust, replay_path=database, image=IMAGE,
                worker_timeout=240, runtime_python=sys.executable,
            )

        def consumed():
            with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as db:
                require(db.execute('PRAGMA quick_check').fetchall() == [('ok',)],
                        'Replay database integrity failure')
                return db.execute('SELECT worker_id, request_id FROM consumed_authorizations').fetchall()

        runtime = adapter()
        denied = context()
        raw_deny = signed_decision(key, denied, allow=False)
        expect_blocked(lambda: runtime.execute(raw_deny, context=denied))
        require(consumed() == [], 'DENY consumed replay state')
        print('SYNTHETIC SIGNED DENY: BLOCKED', flush=True)

        allowed = context()
        raw_allow = signed_decision(key, allowed, allow=True)
        observation = runtime.execute(raw_allow, context=allowed)
        require(observation.get('exit_code') == 0 and observation.get('url') == ACTION['target']
                and type(observation.get('status')) is int and 200 <= observation['status'] < 300,
                'Unexpected runtime observation')
        expected = [(WORKER, allowed.request_id)]
        require(consumed() == expected, 'Unexpected consumption state')
        print('SYNTHETIC SIGNED ALLOW: ACTUAL BOXLITE SUCCESS', flush=True)

        # Ensure replay tests cannot pass solely because authority expired.
        verify_response(raw_allow, context=allowed, trust=trust)
        expect_blocked(lambda: runtime.execute(raw_allow, context=allowed))
        require(consumed() == expected, 'Replay state changed')
        print('VALID AUTHORIZATION REPLAY: BLOCKED', flush=True)

        reopened = adapter()
        verify_response(raw_allow, context=allowed, trust=trust)
        expect_blocked(lambda: reopened.execute(raw_allow, context=allowed))
        require(consumed() == expected, 'Persistent replay state changed')
        print('PERSISTENT REPLAY: BLOCKED', flush=True)
        print(json.dumps({
            'qualification': 'BOXLITE_DEVELOPER_QUICKSTART', 'status': 'PASS',
            'authority': 'SYNTHETIC_EPHEMERAL_ED25519',
            'production_authorization_requests': 0,
            'successful_runtime_observations': 1, 'observation': observation,
            'consumed_authorizations': 1, 'replay_database_integrity': 'ok',
            'replay_valid_before_submission': True,
            'runtime_factory_calls': 'NOT_INDEPENDENTLY_INSTRUMENTED',
            'checks_passed': 4, 'checks_expected': 4,
        }, indent=2), flush=True)
    print('BOXLITE DEVELOPER QUICKSTART: 4/4 PASS', flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print('BLOCKED: Quickstart failed:', type(exc).__name__, file=sys.stderr)
        print('No automatic retry; reconcile uncertain execution before continuing.', file=sys.stderr)
        raise SystemExit(1) from None
