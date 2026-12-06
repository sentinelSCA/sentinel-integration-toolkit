"""Secure retrieval of unverified Sentinel decisions."""

import http.client
import ipaddress
import math
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

from sentinel_toolkit.errors import AuthorizationBlocked
from sentinel_toolkit.client.request import build_request
from sentinel_toolkit.profiles.virtuals_v1 import ENDPOINT
from sentinel_toolkit.verification.codec import (
    MAX_RESPONSE_BYTES,
    parse_response,
)


class NoRedirect(urllib.request.HTTPRedirectHandler):

    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):
        return None


# Match the full authority, not just urlsplit's hostname projection.
# IPv6 literals require brackets; zone identifiers are deliberately excluded.
_DNS_AUTHORITY = re.compile(r"([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?")
_IPV6_AUTHORITY = re.compile(r"\[([0-9A-Fa-f:.]+)\](?::([0-9]{1,5}))?")
_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def _validate_authority(authority):
    if authority.startswith("["):
        match = _IPV6_AUTHORITY.fullmatch(authority)
        if match is None:
            raise ValueError("invalid IPv6 authority")
        host, port = match.groups()
        ipaddress.IPv6Address(host)
    else:
        match = _DNS_AUTHORITY.fullmatch(authority)
        if match is None:
            raise ValueError("invalid host authority")
        host, port = match.groups()
        dns = host.removesuffix(".")
        if not 1 <= len(dns) <= 253 or not all(
            _DNS_LABEL.fullmatch(label) for label in dns.split(".")
        ):
            raise ValueError("invalid DNS name")
        # Reject ambiguous all-numeric address spellings instead of allowing
        # platform-dependent legacy IPv4 parsing.
        if all(re.fullmatch(r"(?:[0-9]+|0[xX][0-9A-Fa-f]+)", label)
               for label in dns.split(".")):
            ipaddress.IPv4Address(host)
    if port is not None and not 1 <= int(port) <= 65535:
        raise ValueError("invalid port")
    return host.lower(), None if port is None else int(port)


def validate_base_url(
    base_url, *, allow_loopback_http=False
):
    if type(allow_loopback_http) is not bool:
        raise AuthorizationBlocked(
            "invalid transport configuration"
        )

    if (
        type(base_url) is not str
        or not base_url
        or not base_url.isascii()
        or any(
            ord(c) <= 32 or ord(c) == 127
            for c in base_url
        )
        or "\\" in base_url
        or "?" in base_url
        or "#" in base_url
        or "%" in base_url
    ):
        raise AuthorizationBlocked("invalid base URL")

    try:
        parsed = urllib.parse.urlsplit(base_url)
        host, port = _validate_authority(parsed.netloc)
        if parsed.hostname != host or parsed.port != port:
            raise ValueError("inconsistent parsed authority")

        if (
            not parsed.netloc
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.netloc.endswith(":")
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or port == 0
        ):
            raise ValueError("invalid origin")

    except ValueError:
        raise AuthorizationBlocked(
            "invalid base URL"
        ) from None

    if parsed.scheme == "https":
        return parsed.scheme + "://" + parsed.netloc

    if (
        parsed.scheme == "http"
        and allow_loopback_http
        and parsed.hostname in ("127.0.0.1", "::1")
    ):
        return parsed.scheme + "://" + parsed.netloc

    raise AuthorizationBlocked(
        "HTTPS required outside explicit loopback testing"
    )


class AuthorizationClient:
    """Fetch decisions; never independently authorize execution."""

    def __init__(
        self,
        *,
        base_url,
        api_key,
        timeout=8.0,
        allow_loopback_http=False,
    ):
        self._base_url = validate_base_url(
            base_url,
            allow_loopback_http=allow_loopback_http,
        )

        if (
            type(api_key) is not str
            or not api_key
            or any(
                ord(c) < 33 or ord(c) > 126
                for c in api_key
            )
        ):
            raise AuthorizationBlocked(
                "invalid authorization credential"
            )

        if (
            type(timeout) not in (int, float)
            or not 0 < timeout <= 60
            or not math.isfinite(timeout)
        ):
            raise AuthorizationBlocked(
                "invalid transport timeout"
            )

        self._api_key = api_key
        self._timeout = float(timeout)

        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            NoRedirect(),
            urllib.request.HTTPSHandler(
                context=ssl.create_default_context()
            ),
        )

    def request_decision(self, *, context, workforce_id):
        body = build_request(
            context,
            workforce_id=workforce_id,
        )

        request = urllib.request.Request(
            self._base_url + ENDPOINT,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "X-API-Key": self._api_key,
            },
        )

        try:
            with self._opener.open(
                request,
                timeout=self._timeout,
            ) as response:

                if response.status != 200:
                    raise AuthorizationBlocked(
                        "unexpected HTTP status"
                    )

                raw = response.read(
                    MAX_RESPONSE_BYTES + 1
                )

                if len(raw) > MAX_RESPONSE_BYTES:
                    raise AuthorizationBlocked(
                        "response exceeds size limit"
                    )

        except urllib.error.HTTPError as exc:
            status = exc.code
            exc.close()

            raise AuthorizationBlocked(
                f"authorization service returned HTTP {status}"
            ) from None

        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            http.client.HTTPException,
            ValueError,
        ):
            raise AuthorizationBlocked(
                "authorization transport failed"
            ) from None

        parse_response(raw)

        return raw
