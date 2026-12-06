"""Replay protection interface.

Concrete implementations must provide atomic,
durable claims within their declared trust domain.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol


@dataclass(frozen=True, slots=True)
class ReplayClaim:
    worker_id: str
    request_id: str
    permit_id: str
    expires_at: datetime


class ReplayStore(Protocol):

    def claim(self, claim: ReplayClaim) -> bool:
        """Atomically consume authorization identifiers.

        Return True only when neither the request nor
        permit identifier was previously consumed within
        the configured worker authority namespace.

        Both identifiers must be claimed atomically.

        Return False on replay.

        Raise an exception if reliable state cannot
        be established.

        Claims must not be released automatically after
        a failed or uncertain execution.
        """
        ...
