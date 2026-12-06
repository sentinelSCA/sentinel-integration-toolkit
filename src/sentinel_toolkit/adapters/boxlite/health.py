"""Restricted BoxLite reference adapter.

Supports only the fixed Sentinel HTTPS health-check action.
This adapter is not a general-purpose command executor.
"""

import asyncio
import re

from datetime import datetime, timezone

from sentinel_toolkit.errors import AuthorizationBlocked

from sentinel_toolkit.enforcement.guard import (
    ExecutorGuard,
    DispatchUncertain,
)

from sentinel_toolkit.verification.codec import (
    canonical_json,
    parse_response,
)

from sentinel_toolkit.verification.verifier import (
    RequestContext,
)


HEALTH_URL = "https://sentinelsca.com/health"

CAPABILITY = "read_url:" + HEALTH_URL

ACTION_BYTES = canonical_json({
    "type": "read_url",
    "target": HEALTH_URL,
})

IMAGE_PATTERN = re.compile(
    r"python@sha256:[0-9a-f]{64}"
)

GUEST_CODE = """import json
import sys
import urllib.request

from datetime import datetime, timezone

URL = "https://sentinelsca.com/health"

try:
    if len(sys.argv) != 2:
        raise ValueError("missing deadline")

    deadline = datetime.fromisoformat(sys.argv[1])

    if deadline.utcoffset() is None:
        raise ValueError("timezone required")

except (ValueError, OverflowError):
    raise SystemExit("invalid authorization deadline")


def require_live():
    if datetime.now(timezone.utc) >= deadline:
        raise SystemExit("authorization expired")


require_live()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    NoRedirect(),
)

request = urllib.request.Request(URL, method="GET")

# Check again after preparing the request and
# immediately before initiating guest network I/O.
require_live()

with opener.open(request, timeout=10) as response:
    print(json.dumps({
        "url": response.geturl(),
        "status": response.status,
    }))
"""


def _new_box(image):
    """Load the optional runtime only when needed."""

    import boxlite

    return boxlite.SimpleBox(
        image=image,
        auto_remove=True,
        reuse_existing=False,
    )


def _check_live(decision):
    if decision.expires_at <= datetime.now(timezone.utc):
        raise DispatchUncertain(
            "authorization expired before guest execution"
        )


def _validate_guest_result(result):
    if (
        type(result.exit_code) is not int
        or result.exit_code != 0
    ):
        raise DispatchUncertain(
            "guest execution unsuccessful"
        )

    if type(result.stdout) is not str:
        raise DispatchUncertain(
            "invalid guest output"
        )

    try:
        observed = parse_response(
            result.stdout.encode("utf-8")
        )

    except (AuthorizationBlocked, UnicodeError):
        raise DispatchUncertain(
            "invalid guest observation"
        ) from None

    status = observed.get("status")

    if (
        set(observed) != {"url", "status"}
        or observed.get("url") != HEALTH_URL
        or type(status) is not int
        or not 200 <= status < 300
    ):
        raise DispatchUncertain(
            "guest observation did not satisfy health action"
        )

    return {
        "exit_code": 0,
        "url": HEALTH_URL,
        "status": status,
    }


class BoxLiteHealthAdapter:
    """Execute a restricted health action through ExecutorGuard.

    Trusted host configuration includes the signing key,
    worker identity, replay store and runtime image.
    """

    def __init__(self, *, trust, replay_store, image):

        if (
            type(image) is not str
            or IMAGE_PATTERN.fullmatch(image) is None
        ):
            raise AuthorizationBlocked(
                "explicit Python image digest required"
            )

        self._image = image

        self._guard = ExecutorGuard(
            trust=trust,
            replay_store=replay_store,
            dispatcher=self._dispatch,
        )

    def execute(self, raw_response, *, context):

        if type(context) is not RequestContext:
            raise AuthorizationBlocked(
                "invalid adapter request context"
            )

        if (
            context.action_bytes != ACTION_BYTES
            or context.capability != CAPABILITY
        ):
            raise AuthorizationBlocked(
                "unsupported BoxLite action or capability"
            )

        # This reference adapter uses a synchronous
        # host interface around the asynchronous SDK.
        # Reject incompatible callers before consuming
        # authorization.
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise AuthorizationBlocked(
                "adapter requires a synchronous caller"
            )

        return self._guard.execute(
            raw_response,
            context=context,
        )

    def _dispatch(self, action_bytes, decision):

        if (
            action_bytes != ACTION_BYTES
            or decision.capability != CAPABILITY
        ):
            raise DispatchUncertain(
                "unexpected dispatch action"
            )

        _check_live(decision)

        try:
            return asyncio.run(
                self._execute_guest(decision)
            )

        except BaseException as exc:
            # PyO3 can expose recoverable Rust panics as
            # BaseException rather than Exception.
            #
            # Classify only the observed native exception
            # type at this trusted runtime boundary.
            # Do not suppress process-control exceptions.
            exception_type = type(exc)

            if (
                exception_type.__module__ == "pyo3_runtime"
                and exception_type.__name__ == "PanicException"
                and not isinstance(exc, Exception)
            ):
                raise DispatchUncertain(
                    "native runtime panic; execution outcome "
                    "uncertain; authorization remains consumed"
                ) from None

            raise

    async def _execute_guest(self, decision):

        async with _new_box(self._image) as box:

            # Runtime initialization may take time.
            # Recheck authorization before invoking exec.
            _check_live(decision)

            result = await box.exec(
                "python",
                "-c",
                GUEST_CODE,
                decision.expires_at.isoformat(),
                timeout=15,
            )

            return _validate_guest_result(result)
