"""Persistent local replay protection for trusted Linux hosts.

All executors in the declared replay domain must share the
same database. This is not distributed replay protection.
"""

import math
import os
import sqlite3
import stat

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from sentinel_toolkit.errors import ToolkitError
from sentinel_toolkit.enforcement.replay import ReplayClaim


APPLICATION_ID = 0x53434131
SCHEMA_VERSION = 1

SCHEMA_SQL = (
    "CREATE TABLE consumed_authorizations ("
    "worker_id TEXT NOT NULL, "
    "request_id TEXT NOT NULL, "
    "permit_id TEXT NOT NULL, "
    "expires_at TEXT NOT NULL, "
    "consumed_at TEXT NOT NULL, "
    "PRIMARY KEY (worker_id, request_id), "
    "UNIQUE (worker_id, permit_id)"
    ")"
)


class ReplayStoreUnavailable(ToolkitError):
    """Reliable replay protection could not be established."""


def _validate_timeout(timeout):
    if (
        type(timeout) not in (int, float)
        or not 0 < timeout <= 60
        or not math.isfinite(timeout)
    ):
        raise ReplayStoreUnavailable(
            "invalid database timeout"
        )

    return float(timeout)


def _validate_location(path):
    try:
        path = Path(path).absolute()
        parent = path.parent

        if parent.resolve(strict=True) != parent:
            raise ReplayStoreUnavailable(
                "database directory must not contain symlinks"
            )

        info = parent.stat(follow_symlinks=False)

        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise ReplayStoreUnavailable(
                "private owner-controlled database directory required"
            )

        return path

    except (OSError, TypeError, ValueError, RuntimeError):
        raise ReplayStoreUnavailable(
            "invalid replay database location"
        ) from None


def _file_identity(path):
    try:
        info = path.stat(follow_symlinks=False)

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise ReplayStoreUnavailable(
                "unsafe replay database file"
            )

        return info.st_dev, info.st_ino

    except OSError:
        raise ReplayStoreUnavailable(
            "replay database missing or inaccessible"
        ) from None


def _connect(path, timeout):
    # mode=rw prevents SQLite from silently creating
    # a missing replay database.
    uri = path.as_uri() + "?mode=rw"

    connection = sqlite3.connect(
        uri,
        uri=True,
        timeout=timeout,
        isolation_level=None,
    )

    try:
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA trusted_schema=OFF")

        return connection

    except BaseException:
        connection.close()
        raise


def _validate_schema(connection):
    application_id = connection.execute(
        "PRAGMA application_id"
    ).fetchone()[0]

    version = connection.execute(
        "PRAGMA user_version"
    ).fetchone()[0]

    journal_mode = connection.execute(
        "PRAGMA journal_mode"
    ).fetchone()[0]

    synchronous = connection.execute(
        "PRAGMA synchronous"
    ).fetchone()[0]

    objects = connection.execute(
        "SELECT type, name, sql "
        "FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' "
        "ORDER BY name"
    ).fetchall()

    expected = [
        (
            "table",
            "consumed_authorizations",
            SCHEMA_SQL,
        )
    ]

    if (
        application_id != APPLICATION_ID
        or version != SCHEMA_VERSION
        or journal_mode.lower() != "delete"
        or synchronous != 2
        or objects != expected
    ):
        raise ReplayStoreUnavailable(
            "unexpected replay database configuration"
        )


class SQLiteReplayStore:
    """Atomic durable replay claims on a trusted local filesystem.

    Initialization is explicit. Normal operation never
    creates a missing database.

    The database must not be deleted, restored to an older
    snapshot or replaced while authorizations remain usable.
    """

    @classmethod
    def initialize(cls, path, *, timeout=5.0):
        """Explicitly provision a new replay database."""

        timeout = _validate_timeout(timeout)
        path = _validate_location(path)

        try:
            fd = os.open(
                path,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NOFOLLOW,
                0o600,
            )

            os.close(fd)

            _file_identity(path)

            with closing(_connect(path, timeout)) as connection:
                connection.execute(
                    "PRAGMA journal_mode=DELETE"
                )

                connection.execute("BEGIN IMMEDIATE")

                connection.execute(SCHEMA_SQL)

                connection.execute(
                    f"PRAGMA application_id={APPLICATION_ID}"
                )

                connection.execute(
                    f"PRAGMA user_version={SCHEMA_VERSION}"
                )

                connection.commit()

                _validate_schema(connection)

            # Persist the new directory entry.
            directory_fd = os.open(
                path.parent,
                os.O_RDONLY | os.O_DIRECTORY,
            )

            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

        except (OSError, sqlite3.Error):
            # Never delete an uncertain or partially initialized
            # database automatically.
            raise ReplayStoreUnavailable(
                "explicit replay database initialization failed"
            ) from None

        return cls(path, timeout=timeout)

    def __init__(self, path, *, timeout=5.0, expected_identity=None):
        """Open an existing initialized database."""

        self._timeout = _validate_timeout(timeout)
        self._path = _validate_location(path)
        self._identity = _file_identity(self._path)
        if expected_identity is not None and (
            type(expected_identity) is not tuple
            or len(expected_identity) != 2
            or any(type(v) is not int or v < 0 for v in expected_identity)
            or self._identity != expected_identity
        ):
            raise ReplayStoreUnavailable("replay database differs from expected identity")

        try:
            with closing(
                _connect(self._path, self._timeout)
            ) as connection:

                _validate_schema(connection)

                result = connection.execute(
                    "PRAGMA quick_check"
                ).fetchall()

                if result != [("ok",)]:
                    raise ReplayStoreUnavailable(
                        "replay database integrity check failed"
                    )

        except (OSError, sqlite3.Error):
            raise ReplayStoreUnavailable(
                "replay database unavailable"
            ) from None

        self._check_identity()

    def _check_identity(self):
        _validate_location(self._path)

        if _file_identity(self._path) != self._identity:
            raise ReplayStoreUnavailable(
                "replay database identity changed"
            )

    @property
    def identity(self):
        """Identity captured on open; valid only in the trusted local domain."""
        return self._identity

    def has_consumed(self, claim: ReplayClaim) -> bool:
        """Read back a matching durable row; never create or release a claim."""
        if (type(claim) is not ReplayClaim
                or type(claim.expires_at) is not datetime
                or claim.expires_at.utcoffset() is None):
            raise ReplayStoreUnavailable("invalid replay claim")
        try:
            self._check_identity()
            with closing(_connect(self._path, self._timeout)) as connection:
                connection.execute("BEGIN")
                _validate_schema(connection)
                self._check_identity()
                row = connection.execute(
                    "SELECT permit_id, expires_at FROM consumed_authorizations "
                    "WHERE worker_id = ? AND request_id = ?",
                    (claim.worker_id, claim.request_id),
                ).fetchone()
                self._check_identity()
            self._check_identity()
            return row == (claim.permit_id, claim.expires_at.astimezone(timezone.utc).isoformat())
        except (OSError, sqlite3.Error, ValueError, OverflowError, TypeError):
            raise ReplayStoreUnavailable("replay consumption readback unavailable") from None

    def claim(self, claim: ReplayClaim) -> bool:
        """Consume request and permit identifiers atomically."""

        if type(claim) is not ReplayClaim:
            raise ReplayStoreUnavailable(
                "invalid replay claim"
            )

        identifiers = (
            claim.worker_id,
            claim.request_id,
            claim.permit_id,
        )

        if not all(
            type(value) is str and bool(value.strip())
            for value in identifiers
        ):
            raise ReplayStoreUnavailable(
                "invalid replay identifiers"
            )

        try:
            if (
                type(claim.expires_at) is not datetime
                or claim.expires_at.utcoffset() is None
            ):
                raise ReplayStoreUnavailable(
                    "invalid replay claim expiration"
                )

            expires = claim.expires_at.astimezone(
                timezone.utc
            )

            self._check_identity()

            with closing(
                _connect(self._path, self._timeout)
            ) as connection:

                connection.execute("BEGIN IMMEDIATE")

                _validate_schema(connection)

                self._check_identity()

                now = datetime.now(timezone.utc)

                if expires <= now:
                    raise ReplayStoreUnavailable(
                        "authorization expired before consumption"
                    )

                cursor = connection.execute(
                    "INSERT INTO consumed_authorizations "
                    "(worker_id, request_id, permit_id, "
                    "expires_at, consumed_at) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT DO NOTHING",
                    (
                        claim.worker_id,
                        claim.request_id,
                        claim.permit_id,
                        expires.isoformat(),
                        now.isoformat(),
                    ),
                )

                if cursor.rowcount not in (0, 1):
                    raise ReplayStoreUnavailable(
                        "unexpected replay consumption result"
                    )

                consumed = cursor.rowcount == 1

                connection.commit()

            self._check_identity()

            return consumed

        except (
            OSError,
            sqlite3.Error,
            ValueError,
            OverflowError,
            UnicodeError,
        ):
            raise ReplayStoreUnavailable(
                "atomic replay consumption unavailable"
            ) from None
