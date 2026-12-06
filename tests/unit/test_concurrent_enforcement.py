"""Concurrent supervised enforcement qualification.

Uses real subprocesses, signatures and persistent replay
claims. Runtime invocation is independently recorded.

No actual BoxLite microVMs are launched by this suite.
"""

import sqlite3
import sys
import threading
import unittest

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch

import test_boxlite_adapter as fixture

from sentinel_toolkit.errors import AuthorizationBlocked

from sentinel_toolkit.enforcement.guard import DispatchUncertain

from sentinel_toolkit.enforcement.sqlite_store import SQLiteReplayStore

from sentinel_toolkit.verification.verifier import RequestContext

from sentinel_toolkit.adapters.boxlite.supervisor import (
    SupervisedBoxLiteHealthAdapter,
)


RUNTIME_PROGRAM = """
import os
import signal
import time

from types import SimpleNamespace

from sentinel_toolkit.adapters.boxlite import health, worker

MARKER = __MARKER__
CRASH = __CRASH__


def record_invocation():

    fd = os.open(
        MARKER,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND,
        0o600,
    )

    try:
        data = (str(os.getpid()) + "\\n").encode("ascii")

        if os.write(fd, data) != len(data):
            raise RuntimeError("incomplete invocation record")

        os.fsync(fd)

    finally:
        os.close(fd)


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


def runtime_factory(image):

    record_invocation()

    # Briefly hold the winning runtime invocation open
    # while other authorization requests compete.
    time.sleep(0.25)

    if CRASH:
        os.kill(os.getpid(), signal.SIGKILL)

    return FakeBox()


health._new_box = runtime_factory

raise SystemExit(worker.main())
"""


class ConcurrentEnforcementTests(unittest.TestCase):

    def setUp(self):

        self.fx = fixture.BoxLiteAdapterTests(
            methodName="test_valid_allow"
        )

        self.addCleanup(self.fx.doCleanups)

        self.fx.setUp()

        self.marker = self.fx.path.with_name(
            "runtime-invocations.log"
        )

    def supervisor(self):

        return SupervisedBoxLiteHealthAdapter(
            trust=self.fx.trust,
            replay_path=self.fx.path,
            image=self.fx.image,
            worker_timeout=20,
        )

    def context(self, request_id):

        return RequestContext.from_action(
            request_id=request_id,
            agent_id=self.fx.context.agent_id,
            capability=self.fx.context.capability,
            action=self.fx.action,
        )

    def signed_job(
        self,
        request_id="request-1",
        permit_id="sentinel_permit_synthetic1",
        **changes,
    ):

        context = self.context(request_id)

        raw = self.fx.signed(
            request_id=request_id,
            execution_permit=permit_id,
            **changes,
        )

        return context, raw

    def command(self, crash=False):

        code = RUNTIME_PROGRAM.replace(
            "__MARKER__",
            repr(str(self.marker)),
        ).replace(
            "__CRASH__",
            repr(crash),
        )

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

    def race(self, jobs, crash=False):

        # Every participant has an independently opened
        # supervisor and replay database connection.
        supervisors = [
            self.supervisor() for _ in jobs
        ]

        barrier = threading.Barrier(len(jobs))

        def compete(index):

            context, raw = jobs[index]

            barrier.wait(timeout=10)

            try:

                result = supervisors[index].execute(
                    raw,
                    context=context,
                )

            except AuthorizationBlocked:
                return "blocked"

            except DispatchUncertain:
                return "uncertain"

            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(result["status"], 200)

            return "success"

        with self.command(crash=crash):

            with ThreadPoolExecutor(
                max_workers=len(jobs)
            ) as pool:

                results = list(
                    pool.map(compete, range(len(jobs)))
                )

        return results

    def invocation_count(self):

        if not self.marker.exists():
            return 0

        records = self.marker.read_text().splitlines()

        self.assertTrue(
            all(record.isdigit() for record in records)
        )

        self.assertEqual(
            len(records),
            len(set(records)),
        )

        return len(records)

    def consumed_rows(self):

        with closing(sqlite3.connect(
            self.fx.path.as_uri() + "?mode=ro",
            uri=True,
        )) as db:

            integrity = db.execute(
                "PRAGMA quick_check"
            ).fetchall()

            self.assertEqual(integrity, [("ok",)])

            return db.execute(
                "SELECT worker_id, request_id, permit_id "
                "FROM consumed_authorizations "
                "ORDER BY request_id"
            ).fetchall()

    def assert_outcomes(
        self,
        results,
        *,
        success,
        blocked,
        uncertain=0,
    ):

        self.assertEqual(
            results.count("success"), success
        )

        self.assertEqual(
            results.count("blocked"), blocked
        )

        self.assertEqual(
            results.count("uncertain"), uncertain
        )

        self.assertEqual(
            len(results),
            success + blocked + uncertain,
        )

        self.assertEqual(
            self.invocation_count(),
            success + uncertain,
        )

    def test_eight_workers_same_authorization(self):

        job = self.signed_job()

        results = self.race([job] * 8)

        self.assert_outcomes(
            results,
            success=1,
            blocked=7,
        )

        self.assertEqual(
            self.consumed_rows(),
            [(
                self.fx.trust.worker_id,
                "request-1",
                "sentinel_permit_synthetic1",
            )],
        )

        print(
            "CONCURRENCY: identical authorization "
            "1 winner / 7 blocked",
            flush=True,
        )

    def test_same_request_different_permits(self):

        jobs = [
            self.signed_job(
                permit_id=f"sentinel_permit_race{i}"
            )
            for i in range(4)
        ]

        results = self.race(jobs)

        self.assert_outcomes(
            results,
            success=1,
            blocked=3,
        )

        rows = self.consumed_rows()

        winner = results.index("success")

        self.assertEqual(
            rows,
            [(
                self.fx.trust.worker_id,
                "request-1",
                f"sentinel_permit_race{winner}",
            )],
        )

        print(
            "CONCURRENCY: request collision "
            "1 winner / 3 blocked",
            flush=True,
        )

    def test_same_permit_different_requests(self):

        jobs = [
            self.signed_job(
                request_id=f"request-race{i}"
            )
            for i in range(4)
        ]

        results = self.race(jobs)

        self.assert_outcomes(
            results,
            success=1,
            blocked=3,
        )

        rows = self.consumed_rows()

        winner = results.index("success")

        self.assertEqual(
            rows,
            [(
                self.fx.trust.worker_id,
                f"request-race{winner}",
                "sentinel_permit_synthetic1",
            )],
        )

        print(
            "CONCURRENCY: permit collision "
            "1 winner / 3 blocked",
            flush=True,
        )

    def test_independent_authorizations(self):

        jobs = [
            self.signed_job(
                request_id=f"request-race{i}",
                permit_id=f"sentinel_permit_race{i}",
            )
            for i in range(4)
        ]

        results = self.race(jobs)

        self.assert_outcomes(
            results,
            success=4,
            blocked=0,
        )

        expected = [
            (
                self.fx.trust.worker_id,
                f"request-race{i}",
                f"sentinel_permit_race{i}",
            )
            for i in range(4)
        ]

        self.assertEqual(
            self.consumed_rows(),
            expected,
        )

        print(
            "CONCURRENCY: independent authorities "
            "4 successful dispatches",
            flush=True,
        )

    def test_fatal_winner_never_restores_authority(self):

        job = self.signed_job()

        results = self.race(
            [job] * 4,
            crash=True,
        )

        self.assert_outcomes(
            results,
            success=0,
            blocked=3,
            uncertain=1,
        )

        self.assertEqual(
            len(self.consumed_rows()),
            1,
        )

        context, raw = job

        # Reopen persistent state through a fresh
        # supervisor and attempt the original decision.
        reopened = self.supervisor()

        with self.command():

            with self.assertRaises(AuthorizationBlocked):

                reopened.execute(
                    raw,
                    context=context,
                )

        self.assertEqual(
            self.invocation_count(),
            1,
        )

        self.assertEqual(
            len(self.consumed_rows()),
            1,
        )

        print(
            "CONCURRENCY: fatal winner "
            "1 uncertain / 3 blocked / replay blocked",
            flush=True,
        )

    def test_mixed_authorized_and_unauthorized(self):

        allow = self.signed_job()

        deny = self.signed_job(
            request_id="request-denied",
            permit_id="sentinel_permit_denied",
            decision="deny",
            capability_granted=False,
        )

        unsigned = (
            self.context("request-unsigned"),
            b'{"decision":"allow"}',
        )

        results = self.race([
            allow,
            deny,
            unsigned,
        ])

        self.assertEqual(
            results,
            ["success", "blocked", "blocked"],
        )

        self.assert_outcomes(
            results,
            success=1,
            blocked=2,
        )

        self.assertEqual(
            self.consumed_rows(),
            [(
                self.fx.trust.worker_id,
                "request-1",
                "sentinel_permit_synthetic1",
            )],
        )

        print(
            "CONCURRENCY: mixed authority "
            "1 successful / 2 blocked",
            flush=True,
        )


if __name__ == "__main__":
    unittest.main()
