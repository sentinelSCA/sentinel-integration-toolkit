import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone, timedelta
from pathlib import Path

from sentinel_toolkit.enforcement.replay import ReplayClaim

from sentinel_toolkit.enforcement.sqlite_store import (
    SQLiteReplayStore,
    ReplayStoreUnavailable,
)


class SQLiteReplayStoreTests(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        self.parent = Path(self.directory.name)
        self.parent.chmod(0o700)

        self.path = self.parent / "replay.sqlite3"

        self.store = SQLiteReplayStore.initialize(
            self.path
        )

        self.expiry = (
            datetime.now(timezone.utc)
            + timedelta(seconds=120)
        )

    def claim(
        self,
        request="request-1",
        permit="permit-1",
        worker="worker-1",
        expires=None,
    ):
        return ReplayClaim(
            worker_id=worker,
            request_id=request,
            permit_id=permit,
            expires_at=(
                self.expiry
                if expires is None
                else expires
            ),
        )

    def test_missing_database_not_created(self):
        missing = self.parent / "missing.sqlite3"

        with self.assertRaises(ReplayStoreUnavailable):
            SQLiteReplayStore(missing)

        self.assertFalse(missing.exists())

    def test_initialization_never_overwrites(self):
        self.assertTrue(self.store.claim(self.claim()))

        with self.assertRaises(ReplayStoreUnavailable):
            SQLiteReplayStore.initialize(self.path)

        reopened = SQLiteReplayStore(self.path)

        self.assertFalse(reopened.claim(self.claim()))

    def test_restart_persistence(self):
        self.assertTrue(self.store.claim(self.claim()))

        reopened = SQLiteReplayStore(self.path)

        self.assertFalse(reopened.claim(self.claim()))

    def test_duplicate_request(self):
        self.assertTrue(self.store.claim(self.claim()))

        self.assertFalse(self.store.claim(
            self.claim(permit="permit-2")
        ))

    def test_duplicate_permit(self):
        self.assertTrue(self.store.claim(self.claim()))

        self.assertFalse(self.store.claim(
            self.claim(request="request-2")
        ))

    def test_distinct_authorizations(self):
        self.assertTrue(self.store.claim(self.claim()))

        self.assertTrue(self.store.claim(
            self.claim(
                request="request-2",
                permit="permit-2",
            )
        ))

    def test_worker_namespace(self):
        self.assertTrue(self.store.claim(self.claim()))

        self.assertTrue(self.store.claim(
            self.claim(worker="worker-2")
        ))

    def test_request_conflict_atomicity(self):
        self.assertTrue(self.store.claim(self.claim()))

        self.assertFalse(self.store.claim(
            self.claim(permit="permit-2")
        ))

        # Failed request collision must not consume permit-2.
        self.assertTrue(self.store.claim(
            self.claim(
                request="request-2",
                permit="permit-2",
            )
        ))

    def test_permit_conflict_atomicity(self):
        self.assertTrue(self.store.claim(self.claim()))

        self.assertFalse(self.store.claim(
            self.claim(request="request-2")
        ))

        # Failed permit collision must not consume request-2.
        self.assertTrue(self.store.claim(
            self.claim(
                request="request-2",
                permit="permit-2",
            )
        ))

    def test_expired_claim(self):
        expired = (
            datetime.now(timezone.utc)
            - timedelta(seconds=1)
        )

        with self.assertRaises(ReplayStoreUnavailable):
            self.store.claim(
                self.claim(expires=expired)
            )

    def test_invalid_claim(self):
        for claim in (
            None,
            {},
            self.claim(request=""),
            self.claim(permit=""),
            self.claim(worker=""),
            self.claim(expires=datetime.now()),
        ):
            with self.subTest(claim=claim):
                with self.assertRaises(ReplayStoreUnavailable):
                    self.store.claim(claim)

    def test_missing_database_after_open(self):
        self.path.unlink()

        with self.assertRaises(ReplayStoreUnavailable):
            self.store.claim(self.claim())

        self.assertFalse(self.path.exists())

    def test_database_replacement_detected(self):
        self.path.rename(self.parent / "old.sqlite3")

        SQLiteReplayStore.initialize(self.path)

        with self.assertRaises(ReplayStoreUnavailable):
            self.store.claim(self.claim())

    def test_corrupt_database_rejected(self):
        self.path.write_bytes(b"invalid SQLite data")

        with self.assertRaises(ReplayStoreUnavailable):
            SQLiteReplayStore(self.path)

    def test_unexpected_schema_rejected(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TABLE unexpected (x TEXT)")
            db.commit()

        with self.assertRaises(ReplayStoreUnavailable):
            self.store.claim(self.claim())

    def test_unsafe_directory_rejected(self):
        unsafe = self.parent / "unsafe"
        unsafe.mkdir()
        unsafe.chmod(0o755)

        with self.assertRaises(ReplayStoreUnavailable):
            SQLiteReplayStore.initialize(
                unsafe / "replay.sqlite3"
            )

    def test_symlink_rejected(self):
        link = self.parent / "linked.sqlite3"
        link.symlink_to(self.path)

        with self.assertRaises(ReplayStoreUnavailable):
            SQLiteReplayStore(link)

    def test_concurrent_threads_single_winner(self):
        barrier = threading.Barrier(8)

        def compete(_):
            barrier.wait(timeout=10)
            return self.store.claim(self.claim())

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(compete, range(8)))

        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 7)

    def test_concurrent_processes_single_winner(self):
        program = """
import sys
from datetime import datetime
from sentinel_toolkit.enforcement.replay import ReplayClaim
from sentinel_toolkit.enforcement.sqlite_store import SQLiteReplayStore

store = SQLiteReplayStore(sys.argv[1])

claim = ReplayClaim(
    "worker-1",
    "request-1",
    "permit-1",
    datetime.fromisoformat(sys.argv[2]),
)

print(int(store.claim(claim)))
"""

        processes = [
            subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    program,
                    str(self.path),
                    self.expiry.isoformat(),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(4)
        ]

        results = []

        try:
            for process in processes:
                stdout, stderr = process.communicate(
                    timeout=15
                )

                self.assertEqual(
                    process.returncode, 0, stderr
                )

                results.append(stdout.strip())

        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

        self.assertEqual(results.count("1"), 1)
        self.assertEqual(results.count("0"), 3)

        self.assertFalse(
            self.store.claim(self.claim())
        )

    def test_locked_database_fails_closed(self):
        store = SQLiteReplayStore(
            self.path,
            timeout=0.05,
        )

        with closing(sqlite3.connect(
            self.path,
            isolation_level=None,
        )) as lock:

            lock.execute("BEGIN IMMEDIATE")

            try:
                with self.assertRaises(ReplayStoreUnavailable):
                    store.claim(self.claim())

            finally:
                lock.rollback()

        self.assertTrue(store.claim(self.claim()))


if __name__ == "__main__":
    unittest.main()
