import json
import unittest
import urllib.error

from unittest.mock import MagicMock

from sentinel_toolkit.errors import AuthorizationBlocked
from sentinel_toolkit.client.request import build_request
from sentinel_toolkit.client.transport import (
    AuthorizationClient,
    NoRedirect,
    validate_base_url,
)
from sentinel_toolkit.verification.verifier import (
    RequestContext,
)


class ClientTests(unittest.TestCase):

    def setUp(self):
        self.action = {
            "type": "read_url",
            "target": "https://example.invalid/health",
        }

        self.context = RequestContext.from_action(
            request_id="synthetic-request",
            agent_id="synthetic-agent",
            capability="synthetic-read",
            action=self.action,
        )

        self.client = AuthorizationClient(
            base_url="https://example.invalid",
            api_key="synthetic-test-key",
        )

        self.opener = MagicMock()
        self.client._opener = self.opener

        self.response = MagicMock()
        self.response.status = 200
        self.response.read.return_value = (
            b'{"decision":"allow"}'
        )

        self.opener.open.return_value.__enter__.return_value = (
            self.response
        )

    def request(self):
        return self.client.request_decision(
            context=self.context,
            workforce_id="synthetic-workforce",
        )

    def test_https_origin(self):
        self.assertEqual(
            validate_base_url("https://example.invalid/"),
            "https://example.invalid",
        )

    def test_external_http_rejected(self):
        with self.assertRaises(AuthorizationBlocked):
            validate_base_url(
                "http://example.invalid",
                allow_loopback_http=True,
            )

    def test_loopback_requires_opt_in(self):
        with self.assertRaises(AuthorizationBlocked):
            validate_base_url("http://127.0.0.1:8000")

    def test_explicit_loopback(self):
        self.assertEqual(
            validate_base_url(
                "http://127.0.0.1:8000",
                allow_loopback_http=True,
            ),
            "http://127.0.0.1:8000",
        )

    def test_invalid_origins(self):
        for origin in (
            "ftp://example.invalid",
            "https://user:password@example.invalid",
            "https://example.invalid/path",
            "https://example.invalid?query=1",
            "https://example.invalid#fragment",
            "https://example.invalid:99999",
            "https://example.invalid:0",
            "https://example.invalid:",
            "https://",
            " https://example.invalid",
            "https://example.invalid\\other",
            "https://example.invalid%0a",
        ):
            with self.subTest(origin=origin):
                with self.assertRaises(AuthorizationBlocked):
                    validate_base_url(origin)

    def test_invalid_credentials(self):
        for key in ("", None, "key\ninjected", "key with spaces"):
            with self.subTest(key=key):
                with self.assertRaises(AuthorizationBlocked):
                    AuthorizationClient(
                        base_url="https://example.invalid",
                        api_key=key,
                    )

    def test_invalid_timeout(self):
        for timeout in (0, -1, 61, True, None, float("nan")):
            with self.subTest(timeout=timeout):
                with self.assertRaises(AuthorizationBlocked):
                    AuthorizationClient(
                        base_url="https://example.invalid",
                        api_key="test-key",
                        timeout=timeout,
                    )

    def test_request_contract(self):
        payload = json.loads(build_request(
            self.context,
            workforce_id="synthetic-workforce",
        ))

        self.assertEqual(payload, {
            "request_id": "synthetic-request",
            "requesting_agent": "synthetic-agent",
            "agent_id": "synthetic-agent",
            "workforce_id": "synthetic-workforce",
            "mode": "enforce",
            "capability": "synthetic-read",
            "proposed_action": self.action,
        })

    def test_action_snapshot(self):
        self.action["target"] = "modified"

        payload = json.loads(build_request(
            self.context,
            workforce_id="synthetic-workforce",
        ))

        self.assertEqual(
            payload["proposed_action"]["target"],
            "https://example.invalid/health",
        )

    def test_empty_workforce(self):
        with self.assertRaises(AuthorizationBlocked):
            build_request(self.context, workforce_id="")

    def test_successful_transport(self):
        self.assertEqual(
            self.request(),
            b'{"decision":"allow"}',
        )

        req = self.opener.open.call_args.args[0]

        self.assertEqual(req.get_method(), "POST")

        self.assertEqual(
            req.full_url,
            "https://example.invalid"
            "/api/v2/integrations/virtuals/worker/govern",
        )

        self.assertEqual(
            req.get_header("X-api-key"),
            "synthetic-test-key",
        )

        self.assertEqual(
            req.get_header("Content-type"),
            "application/json",
        )

    def test_redirect_prohibited(self):
        handler = NoRedirect()

        self.assertIsNone(
            handler.redirect_request(
                None, None, 302, "Found", {},
                "https://other.invalid",
            )
        )

    def test_network_failure(self):
        self.opener.open.side_effect = urllib.error.URLError(
            "sensitive diagnostic"
        )

        with self.assertRaises(AuthorizationBlocked) as error:
            self.request()

        self.assertNotIn(
            "sensitive diagnostic",
            str(error.exception),
        )

    def test_http_failure(self):
        self.opener.open.side_effect = urllib.error.HTTPError(
            "https://example.invalid",
            403,
            "sensitive diagnostic",
            {},
            None,
        )

        with self.assertRaises(AuthorizationBlocked) as error:
            self.request()

        self.assertIn("403", str(error.exception))
        self.assertNotIn(
            "sensitive diagnostic",
            str(error.exception),
        )

    def test_oversized_response(self):
        self.response.read.return_value = b"x" * 65537

        with self.assertRaises(AuthorizationBlocked):
            self.request()

    def test_malformed_response(self):
        self.response.read.return_value = b"not-json"

        with self.assertRaises(AuthorizationBlocked):
            self.request()

    def test_duplicate_response_keys(self):
        self.response.read.return_value = (
            b'{"decision":"deny","decision":"allow"}'
        )

        with self.assertRaises(AuthorizationBlocked):
            self.request()

    def test_response_remains_unverified(self):
        self.response.read.return_value = (
            b'{"decision":"deny"}'
        )

        self.assertEqual(
            self.request(),
            b'{"decision":"deny"}',
        )


if __name__ == "__main__":
    unittest.main()
