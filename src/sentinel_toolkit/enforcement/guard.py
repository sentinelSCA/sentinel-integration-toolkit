"""Runtime-independent pre-execution authorization guard."""

import inspect

from datetime import datetime, timezone

from sentinel_toolkit.errors import (
    ToolkitError,
    AuthorizationBlocked,
)

from sentinel_toolkit.enforcement.replay import ReplayClaim

from sentinel_toolkit.verification.verifier import (
    TrustConfig,
    RequestContext,
    verify_response,
)


class DispatchUncertain(ToolkitError):
    """Dispatch failed or its execution outcome is uncertain."""


class ExecutorGuard:
    """Enforce authorization before trusted synchronous dispatch.

    The replay store and dispatcher are trusted host
    dependencies, not untrusted agent-controlled inputs.
    """

    def __init__(
        self,
        *,
        trust,
        replay_store,
        dispatcher,
    ):
        if type(trust) is not TrustConfig:
            raise AuthorizationBlocked(
                "invalid guard trust configuration"
            )

        if not callable(
            getattr(replay_store, "claim", None)
        ):
            raise AuthorizationBlocked(
                "replay protection is required"
            )

        if (
            not callable(dispatcher)
            or inspect.iscoroutinefunction(dispatcher)
            or inspect.iscoroutinefunction(
                getattr(dispatcher, "__call__", None)
            )
        ):
            raise AuthorizationBlocked(
                "trusted synchronous dispatcher required"
            )

        self._trust = trust
        self._replay_store = replay_store
        self._dispatcher = dispatcher

    def execute(self, raw_response, *, context):
        """Verify, consume authorization and dispatch once."""

        if type(context) is not RequestContext:
            raise AuthorizationBlocked(
                "invalid execution context"
            )

        if type(raw_response) is not bytes:
            raise AuthorizationBlocked(
                "original signed response bytes required"
            )

        # Snapshot the trusted request context.
        context = RequestContext(
            request_id=context.request_id,
            agent_id=context.agent_id,
            capability=context.capability,
            action_bytes=context.action_bytes,
        )

        # Never trust an externally constructed
        # VerifiedDecision object.
        verified = verify_response(
            raw_response,
            context=context,
            trust=self._trust,
        )

        claim = ReplayClaim(
            worker_id=verified.worker_id,
            request_id=verified.request_id,
            permit_id=verified.permit_id,
            expires_at=verified.expires_at,
        )

        try:
            claimed = self._replay_store.claim(claim)

        except Exception:
            raise AuthorizationBlocked(
                "replay protection unavailable"
            ) from None

        if claimed is not True:
            raise AuthorizationBlocked(
                "authorization replay or invalid claim"
            )

        # The replay claim remains consumed even
        # if subsequent verification fails.
        verified = verify_response(
            raw_response,
            context=context,
            trust=self._trust,
        )

        if verified.expires_at <= datetime.now(timezone.utc):
            raise AuthorizationBlocked(
                "authorization expired before dispatch"
            )

        # Only the immutable verified action snapshot
        # crosses this dispatch boundary.
        try:
            result = self._dispatcher(
                context.action_bytes,
                verified,
            )

            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()

                raise DispatchUncertain(
                    "unexpected asynchronous dispatch result"
                )

            return result

        except DispatchUncertain:
            raise

        except Exception:
            # The dispatcher may already have performed
            # a side effect. Never retry automatically.
            raise DispatchUncertain(
                "dispatch outcome uncertain; no automatic retry"
            ) from None
