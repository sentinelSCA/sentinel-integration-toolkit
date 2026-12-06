"""Actual subprocess fault-containment tests.

Runtime workloads are simulated. OS process failures
are real. No BoxLite microVMs are started.
"""

import os
import signal
import subprocess
import time
import sys
import unittest

from unittest.mock import patch

import test_boxlite_adapter as fixture

from sentinel_toolkit.errors import AuthorizationBlocked

from sentinel_toolkit.enforcement.guard import DispatchUncertain

from sentinel_toolkit.enforcement.sqlite_store import SQLiteReplayStore

from sentinel_toolkit.adapters.boxlite.supervisor import (
    _read_result, _terminate_group, SupervisedBoxLiteHealthAdapter,
)


FAKE_RUNTIME = """
from types import SimpleNamespace
from sentinel_toolkit.adapters.boxlite import health, worker

class FakeBox:

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def exec(self, *args, **kwargs):
        return SimpleNamespace(
            exit_code=0,
            stdout='{"url":"https://sentinelsca.com/health","status":200}',
        )

health._new_box = lambda image: FakeBox()

raise SystemExit(worker.main())
"""


CRASH_AFTER_CLAIM = """
import os
import signal

from sentinel_toolkit.adapters.boxlite import health, worker

def crash(image):
    os.kill(os.getpid(), signal.SIGKILL)

health._new_box = crash

raise SystemExit(worker.main())
"""


HANG_AFTER_CLAIM = """
import time

from sentinel_toolkit.adapters.boxlite import health, worker

def hang(image):
    time.sleep(60)
    raise RuntimeError("unexpected continuation")

health._new_box = hang

raise SystemExit(worker.main())
"""


class RuntimeSupervisorTests(unittest.TestCase):

    def setUp(self):

        self.fx = fixture.BoxLiteAdapterTests(
            methodName="test_valid_allow"
        )

        self.addCleanup(self.fx.doCleanups)

        self.fx.setUp()

        self.supervisor = self.new_supervisor()

    def new_supervisor(self, timeout=15):

        return SupervisedBoxLiteHealthAdapter(
            trust=self.fx.trust,
            replay_path=self.fx.path,
            image=self.fx.image,
            worker_timeout=timeout,
        )

    def execute(self, raw=None):

        return self.supervisor.execute(
            self.fx.signed() if raw is None else raw,
            context=self.fx.context,
        )

    def command(self, code):

        return patch(
            "sentinel_toolkit.adapters.boxlite.supervisor._worker_command",
            side_effect=lambda python, result_path: [
                python,
                "-B",
                "-s",
                "-c",
                code,
                str(result_path),
            ],
        )

    def assert_consumed(self, raw):

        reopened = SQLiteReplayStore(self.fx.path)

        self.fx.adapter = self.fx.new_adapter(reopened)

        with self.assertRaises(AuthorizationBlocked):
            self.fx.execute(raw)

        self.fx.factory.assert_not_called()

    def test_signed_deny_never_launches_worker(self):

        with patch(
            "sentinel_toolkit.adapters.boxlite.supervisor.subprocess.Popen"
        ) as launch:

            with self.assertRaises(AuthorizationBlocked):
                self.execute(
                    self.fx.signed(decision="deny")
                )

            launch.assert_not_called()

    def test_unsigned_allow_never_launches_worker(self):

        with patch(
            "sentinel_toolkit.adapters.boxlite.supervisor.subprocess.Popen"
        ) as launch:

            with self.assertRaises(AuthorizationBlocked):
                self.execute(b'{"decision":"allow"}')

            launch.assert_not_called()

    def test_actual_worker_success(self):

        with self.command(FAKE_RUNTIME):

            result = self.execute()

        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["status"], 200)

    def test_worker_replay_blocked(self):

        raw = self.fx.signed()

        with self.command(FAKE_RUNTIME):
            self.execute(raw)

        # Run the genuine worker entrypoint without
        # substituting a runtime implementation.
        with self.assertRaises(AuthorizationBlocked):
            self.execute(raw)

    def test_fatal_process_failure_after_claim(self):

        raw = self.fx.signed()

        with self.command(CRASH_AFTER_CLAIM):

            with self.assertRaises(DispatchUncertain):
                self.execute(raw)

        self.assert_consumed(raw)

    def test_timeout_after_claim(self):

        raw = self.fx.signed()

        self.supervisor = self.new_supervisor(
            timeout=5
        )

        with self.command(HANG_AFTER_CLAIM):

            with self.assertRaises(DispatchUncertain):
                self.execute(raw)

        self.assert_consumed(raw)

    def test_missing_result_rejected(self):

        with self.command(
            "import sys; sys.stdin.buffer.read()"
        ):

            with self.assertRaises(DispatchUncertain):
                self.execute()

    def test_malformed_result_rejected(self):

        code = """
import sys
from pathlib import Path

sys.stdin.buffer.read()

Path(sys.argv[1]).write_text("invalid-json")
"""

        with self.command(code):

            with self.assertRaises(DispatchUncertain):
                self.execute()

    def test_duplicate_result_keys_rejected(self):

        code = """
import sys
from pathlib import Path

sys.stdin.buffer.read()

Path(sys.argv[1]).write_text(
    '{"status":"blocked","status":"uncertain"}'
)
"""

        with self.command(code):

            with self.assertRaises(DispatchUncertain):
                self.execute()

    def test_oversized_result_rejected(self):

        code = """
import sys
from pathlib import Path

sys.stdin.buffer.read()

Path(sys.argv[1]).write_bytes(b"x" * 4097)
"""

        with self.command(code):

            with self.assertRaises(DispatchUncertain):
                self.execute()

    def test_invalid_worker_timeout(self):

        for value in (
            0,
            -1,
            601,
            float("inf"),
            float("nan"),
            True,
        ):

            with self.subTest(timeout=value):

                with self.assertRaises(
                    AuthorizationBlocked
                ):
                    self.new_supervisor(value)

    def test_replaced_replay_database_blocks_worker(self):

        self.fx.path.rename(
            self.fx.path.with_name("previous.sqlite3")
        )

        SQLiteReplayStore.initialize(self.fx.path)

        with patch(
            "sentinel_toolkit.adapters.boxlite.supervisor.subprocess.Popen"
        ) as launch:

            with self.assertRaises(AuthorizationBlocked):
                self.execute()

            launch.assert_not_called()


    def test_result_fifo_rejected(self):
        path = self.fx.path.with_name("result-fifo")
        os.mkfifo(path, 0o600)
        with self.assertRaises(DispatchUncertain):
            _read_result(path)

    def test_result_symlink_rejected(self):
        path = self.fx.path.with_name("result-link")
        path.symlink_to(self.fx.path)
        with self.assertRaises(DispatchUncertain):
            _read_result(path)

    def test_result_hardlink_rejected(self):
        path = self.fx.path.with_name("result-link")
        os.link(self.fx.path, path)
        with self.assertRaises(DispatchUncertain):
            _read_result(path)

    def test_result_wrong_mode_rejected(self):
        path = self.fx.path.with_name("result.json")
        path.write_text('{"status":"blocked"}')
        path.chmod(0o644)
        with self.assertRaises(DispatchUncertain):
            _read_result(path)

    def test_result_deep_json_rejected(self):
        path = self.fx.path.with_name("result.json")
        path.write_text('{"x":' + '[' * 1500 + '0' + ']' * 1500 + '}')
        path.chmod(0o600)
        with self.assertRaises(DispatchUncertain):
            _read_result(path)

    def test_success_without_consumption_rejected(self):
        code = """
import sys
from pathlib import Path
sys.stdin.buffer.read()
Path(sys.argv[1]).write_text('{"status":"success","observation":{"exit_code":0,"url":"https://sentinelsca.com/health","status":200}}')
"""
        with self.command(code):
            with self.assertRaises(DispatchUncertain):
                self.execute()
        # No synthetic claim is added by the parent.
        from sentinel_toolkit.enforcement.replay import ReplayClaim
        from sentinel_toolkit.verification.verifier import verify_response
        v = verify_response(self.fx.signed(), context=self.fx.context, trust=self.fx.trust)
        self.assertFalse(self.fx.store.has_consumed(ReplayClaim(v.worker_id, v.request_id, v.permit_id, v.expires_at)))

    def test_success_with_wrong_permit_rejected(self):
        from sentinel_toolkit.enforcement.replay import ReplayClaim
        from sentinel_toolkit.verification.verifier import verify_response
        v = verify_response(self.fx.signed(), context=self.fx.context, trust=self.fx.trust)
        self.assertTrue(self.fx.store.claim(ReplayClaim(v.worker_id, v.request_id, "sentinel_permit_other", v.expires_at)))
        code = """
import sys
from pathlib import Path
sys.stdin.buffer.read()
Path(sys.argv[1]).write_text('{"status":"success","observation":{"exit_code":0,"url":"https://sentinelsca.com/health","status":200}}')
"""
        with self.command(code):
            with self.assertRaises(DispatchUncertain):
                self.execute()

    def test_worker_replacement_after_parent_check_rejected(self):
        code = """
import json, sys
from pathlib import Path
from sentinel_toolkit.adapters.boxlite import health, worker
from sentinel_toolkit.enforcement.sqlite_store import SQLiteReplayStore, ReplayStoreUnavailable
payload = json.loads(sys.stdin.buffer.read())
path = Path(payload['replay_path'])
path.rename(path.with_name('previous.sqlite3'))
SQLiteReplayStore.initialize(path)
marker = path.with_name('runtime-invoked')
def fail(image):
    marker.touch()
    raise RuntimeError('unexpected invocation')
health._new_box = fail
try:
    worker._execute(payload)
except ReplayStoreUnavailable:
    path.with_name('identity-rejected').touch()
else:
    raise RuntimeError('replacement accepted')
"""
        with self.command(code):
            with self.assertRaises(DispatchUncertain):
                self.execute()
        self.assertTrue(self.fx.path.with_name('identity-rejected').exists())
        self.assertFalse(self.fx.path.with_name('runtime-invoked').exists())
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.fx.path.as_uri() + '?mode=ro', uri=True)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM consumed_authorizations').fetchone()[0], 0)


    def _assert_group_cleanup(self, ending, timeout=15):
        # Real child and same-group descendant, no native runtime. The
        # descendant is bounded even if the implementation under test fails.
        marker = self.fx.path.with_name("descendant-pid")
        code = """
import os, subprocess, sys, time
from pathlib import Path
sys.stdin.buffer.read()
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(12)'],
                         stdin=subprocess.DEVNULL)
Path(%r).write_text(str(child.pid))
""" % str(marker) + ending
        actual_killpg = os.killpg
        observed = []
        def checked_killpg(pid, sig):
            # Confirm the parent still owns its unreaped worker at signal time.
            info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            observed.append(info is not None)
            return actual_killpg(pid, sig)
        self.supervisor = self.new_supervisor(timeout=timeout)
        with self.command(code), patch(
            "sentinel_toolkit.adapters.boxlite.supervisor.os.killpg",
            side_effect=checked_killpg,
        ):
            with self.assertRaises(DispatchUncertain):
                self.execute()
        self.assertEqual(len(observed), 1)
        self.assertTrue(marker.exists())
        pid = int(marker.read_text())
        deadline = time.monotonic() + 2
        while True:
            try:
                from pathlib import Path
                state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except FileNotFoundError:
                break
            if state == "Z":
                break
            if time.monotonic() >= deadline:
                self.fail("same-group descendant still running")
            time.sleep(0.02)
        return observed[0]

    def test_abnormal_exit_cleans_group_before_reaping(self):
        self.assertTrue(self._assert_group_cleanup("raise SystemExit(7)"))

    def test_timeout_cleans_group_while_leader_owned(self):
        self.assertFalse(self._assert_group_cleanup("time.sleep(12)", timeout=2))

    def test_uncertain_result_cleans_group_before_reaping(self):
        self.assertTrue(self._assert_group_cleanup(
            "Path(sys.argv[1]).write_text('{\"status\":\"uncertain\"}')"))

    def test_already_reaped_worker_is_not_signalled(self):
        process = subprocess.Popen([sys.executable, '-c', 'pass'], start_new_session=True)
        process.wait(timeout=5)
        with patch("sentinel_toolkit.adapters.boxlite.supervisor.os.killpg") as kill:
            self.assertFalse(_terminate_group(process))
            kill.assert_not_called()

    def test_normal_worker_success_does_not_signal_group(self):
        with self.command(FAKE_RUNTIME), patch(
            "sentinel_toolkit.adapters.boxlite.supervisor.os.killpg"
        ) as kill:
            self.assertEqual(self.execute()["status"], 200)
            kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()
