"""Supervised BoxLite execution on trusted Linux hosts.

The runtime worker independently verifies authority and
consumes it in persistent storage before runtime dispatch.
"""

import asyncio
import base64
import stat
import math
import os
import signal
import subprocess
import sys
import tempfile
import time

from pathlib import Path

from sentinel_toolkit.errors import AuthorizationBlocked

from sentinel_toolkit.enforcement.guard import DispatchUncertain

from sentinel_toolkit.enforcement.sqlite_store import SQLiteReplayStore

from sentinel_toolkit.verification.codec import canonical_json, parse_response
from sentinel_toolkit.enforcement.replay import ReplayClaim

from sentinel_toolkit.verification.verifier import (
    RequestContext,
    TrustConfig,
    verify_response,
)

from sentinel_toolkit.adapters.boxlite.health import (
    ACTION_BYTES,
    CAPABILITY,
    HEALTH_URL,
    IMAGE_PATTERN,
)


MAX_WORKER_INPUT = 262144
MAX_WORKER_OUTPUT = 4096


def _worker_command(python, result_path):
    return [
        python,
        "-B",
        "-s",
        "-m",
        "sentinel_toolkit.adapters.boxlite.worker",
        str(result_path),
    ]


def _worker_environment():

    allowed = (
        "HOME",
        "PATH",
        "BOXLITE_HOME",
        "BOXLITE_TMPDIR",
        "TMPDIR",
        "XDG_CACHE_HOME",
    )

    environment = {
        name: os.environ[name]
        for name in allowed
        if name in os.environ
    }

    environment.setdefault("HOME", str(Path.home()))

    environment.setdefault(
        "PATH",
        "/usr/local/bin:/usr/bin:/bin",
    )

    environment["PYTHONPATH"] = str(
        Path(__file__).resolve().parents[3]
    )

    environment["PYTHONNOUSERSITE"] = "1"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"

    return environment


def _peek_exit(process):
    # WNOWAIT leaves the child unreaped, reserving its PID while we
    # decide whether to signal the dedicated process group.
    if process.returncode is not None:
        raise ChildProcessError("worker already reaped")
    return os.waitid(os.P_PID, process.pid,
                     os.WEXITED | os.WNOHANG | os.WNOWAIT)


def _wait_worker_exit(process, timeout):
    deadline = time.monotonic() + timeout
    while True:
        info = _peek_exit(process)
        if info is not None:
            return info
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired("runtime worker", timeout)
        time.sleep(min(0.02, remaining))


def _terminate_group(process):
    # Do not signal a numeric group after the leader has been reaped.
    # The host must grant this supervisor exclusive child-reaping ownership.
    try:
        _peek_exit(process)
    except (OSError, ChildProcessError):
        return False

    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        return False

    try:
        process.wait(timeout=5)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return True


def _read_result(path):

    try:
        # Open without following symlinks or blocking on a FIFO.
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("unsafe worker result file")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (
                (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino)
                or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
                or not 0 < info.st_size <= MAX_WORKER_OUTPUT
            ):
                raise ValueError("unsafe worker result file")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(MAX_WORKER_OUTPUT + 1)
        finally:
            os.close(fd)

        if len(raw) > MAX_WORKER_OUTPUT or len(raw) != info.st_size:
            raise ValueError("invalid worker result size")

        record = parse_response(raw)

    except (OSError, ValueError, UnicodeError, AuthorizationBlocked, RecursionError):
        raise DispatchUncertain(
            "missing or invalid worker result"
        ) from None

    if type(record) is not dict:
        raise DispatchUncertain(
            "invalid worker result structure"
        )

    if record == {"status": "blocked"}:
        raise AuthorizationBlocked(
            "runtime worker rejected authorization"
        )

    if record == {"status": "uncertain"}:
        raise DispatchUncertain(
            "runtime worker reported uncertain execution"
        )

    if (
        set(record) != {"status", "observation"}
        or record["status"] != "success"
    ):
        raise DispatchUncertain(
            "unexpected worker result"
        )

    observation = record["observation"]

    if (
        type(observation) is not dict
        or set(observation) != {
            "exit_code", "url", "status"
        }
        or type(observation["exit_code"]) is not int
        or observation["exit_code"] != 0
        or observation["url"] != HEALTH_URL
        or type(observation["status"]) is not int
        or not 200 <= observation["status"] < 300
    ):
        raise DispatchUncertain(
            "invalid runtime observation"
        )

    return observation


class SupervisedBoxLiteHealthAdapter:
    """Execute the restricted health action in a worker process.

    The interpreter, runtime image, replay database and
    signing identity are trusted host configuration.

    Process isolation is for fault containment, not a
    security sandbox against a malicious local process.
    """

    def __init__(
        self,
        *,
        trust,
        replay_path,
        image,
        worker_timeout=120,
        runtime_python=None,
    ):

        if type(trust) is not TrustConfig:
            raise AuthorizationBlocked(
                "invalid supervisor trust configuration"
            )

        if (
            type(image) is not str
            or IMAGE_PATTERN.fullmatch(image) is None
        ):
            raise AuthorizationBlocked(
                "explicit Python image digest required"
            )

        if (
            type(worker_timeout) not in (int, float)
            or not 0 < worker_timeout <= 600
            or not math.isfinite(worker_timeout)
        ):
            raise AuthorizationBlocked(
                "invalid worker timeout"
            )

        python = (
            sys.executable
            if runtime_python is None
            else runtime_python
        )

        if (
            type(python) is not str
            or not os.path.isabs(python)
            or not os.path.isfile(python)
            or not os.access(python, os.X_OK)
        ):
            raise AuthorizationBlocked(
                "invalid trusted runtime interpreter"
            )

        self._trust = trust
        self._image = image
        self._timeout = float(worker_timeout)
        self._python = python

        self._replay_path = Path(replay_path).absolute()

        # Existing database only. Never provision it
        # automatically during supervised execution.
        self._store = SQLiteReplayStore(self._replay_path)

    def execute(self, raw_response, *, context):

        if (
            type(context) is not RequestContext
            or type(raw_response) is not bytes
        ):
            raise AuthorizationBlocked(
                "original signed response and context required"
            )

        if (
            context.action_bytes != ACTION_BYTES
            or context.capability != CAPABILITY
        ):
            raise AuthorizationBlocked(
                "unsupported supervised action"
            )

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise AuthorizationBlocked(
                "supervisor requires synchronous caller"
            )

        context = RequestContext(
            request_id=context.request_id,
            agent_id=context.agent_id,
            capability=context.capability,
            action_bytes=context.action_bytes,
        )

        # Unauthorized requests never launch a worker.
        verified = verify_response(
            raw_response,
            context=context,
            trust=self._trust,
        )

        # Detect changes to this supervisor's local
        # replay database identity before worker launch.
        try:
            self._store._check_identity()
        except Exception:
            raise AuthorizationBlocked(
                "replay state unavailable"
            ) from None

        payload = canonical_json({
            "worker_id": self._trust.worker_id,
            "public_key_b64":
                self._trust.public_key_b64,
            "request_id": context.request_id,
            "agent_id": context.agent_id,
            "raw_response": base64.b64encode(
                raw_response
            ).decode("ascii"),
            "replay_path": str(self._replay_path),
            "replay_identity": list(self._store.identity),
            "image": self._image,
        })

        if len(payload) > MAX_WORKER_INPUT:
            raise AuthorizationBlocked(
                "worker input exceeds limit"
            )

        observation = self._execute_worker(payload)
        # A success must be consistent with durable consumption in the
        # parent's configured replay domain. This is not a signed receipt
        # or proof against a malicious local worker.
        try:
            consumed = self._store.has_consumed(ReplayClaim(
                worker_id=verified.worker_id,
                request_id=verified.request_id,
                permit_id=verified.permit_id,
                expires_at=verified.expires_at,
            ))
        except Exception:
            raise DispatchUncertain("replay consumption cannot be confirmed") from None
        if consumed is not True:
            raise DispatchUncertain("worker success lacks matching replay consumption")
        return observation

    def _execute_worker(self, payload):

        with tempfile.TemporaryDirectory(
            prefix="sentinel-runtime-"
        ) as directory:

            result_path = Path(directory) / "result.json"

            # Linux anonymous input avoids a blocking pipe write and avoids
            # communicate(), which reaps the child before group cleanup.
            # No named file or command-line copy of the signed response.
            if signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN:
                raise AuthorizationBlocked("exclusive child reaping required")
            try:
                with os.fdopen(os.memfd_create("sentinel-worker-input", os.MFD_CLOEXEC), "w+b") as incoming:
                    incoming.write(payload)
                    incoming.flush()
                    incoming.seek(0)
                    process = subprocess.Popen(
                        _worker_command(self._python, result_path),
                        stdin=incoming,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        cwd=directory,
                        env=_worker_environment(),
                        start_new_session=True,
                        close_fds=True,
                        umask=0o077,
                    )
            except (OSError, AttributeError):
                raise DispatchUncertain("runtime worker launch failed") from None

            try:
                info = _wait_worker_exit(process, self._timeout)
                if info.si_code != os.CLD_EXITED or info.si_status != 0:
                    raise DispatchUncertain("runtime worker terminated unexpectedly")
                # Normal exit: read the result before reaping so malformed
                # or uncertain outcomes also receive group cleanup.
                observation = _read_result(result_path)
            except subprocess.TimeoutExpired:
                _terminate_group(process)
                raise DispatchUncertain("runtime worker timeout; no automatic retry") from None
            except AuthorizationBlocked:
                _terminate_group(process)
                raise
            except DispatchUncertain:
                _terminate_group(process)
                raise
            except (OSError, ChildProcessError):
                _terminate_group(process)
                raise DispatchUncertain("runtime worker lifecycle unavailable") from None
            except BaseException:
                _terminate_group(process)
                raise

            # Only a normal observed exit and valid result reach this point.
            try:
                if process.wait(timeout=5) != 0:
                    raise DispatchUncertain("runtime worker exit mismatch")
            except (OSError, subprocess.TimeoutExpired):
                _terminate_group(process)
                raise DispatchUncertain("runtime worker reap failed") from None

            try:
                self._store._check_identity()
            except Exception:
                raise DispatchUncertain(
                    "replay state changed during execution"
                ) from None

            return observation
