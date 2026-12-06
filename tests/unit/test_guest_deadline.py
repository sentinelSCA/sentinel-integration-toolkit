"""Guest authorization deadline qualification.

Executes the actual guest Python program with a
simulated network opener. No network traffic occurs.
"""

import io
import json
import sys
import unittest

from contextlib import redirect_stdout
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch

from sentinel_toolkit.adapters.boxlite.health import (
    GUEST_CODE,
    HEALTH_URL,
)


class GuestDeadlineTests(unittest.TestCase):

    def setUp(self):

        self.now = datetime.now(timezone.utc)

        self.opener = MagicMock()

        response = (
            self.opener.open.return_value.__enter__.return_value
        )

        response.status = 200
        response.geturl.return_value = HEALTH_URL

    def run_guest(self, arguments):

        output = io.StringIO()

        with (
            patch.object(sys, "argv", ["guest", *arguments]),
            patch(
                "urllib.request.build_opener",
                return_value=self.opener,
            ),
            redirect_stdout(output),
        ):

            exec(
                compile(
                    GUEST_CODE,
                    "<qualified-guest>",
                    "exec",
                ),
                {},
            )

        return output.getvalue()

    def test_valid_deadline(self):

        deadline = (
            self.now + timedelta(seconds=60)
        ).isoformat()

        output = self.run_guest([deadline])

        self.assertEqual(
            json.loads(output),
            {
                "url": HEALTH_URL,
                "status": 200,
            },
        )

        self.opener.open.assert_called_once()

        request = self.opener.open.call_args.args[0]

        self.assertEqual(request.full_url, HEALTH_URL)
        self.assertEqual(request.get_method(), "GET")

    def test_expired_deadline(self):

        deadline = (
            self.now - timedelta(seconds=1)
        ).isoformat()

        with self.assertRaises(SystemExit):
            self.run_guest([deadline])

        self.opener.open.assert_not_called()

    def test_missing_deadline(self):

        with self.assertRaises(SystemExit):
            self.run_guest([])

        self.opener.open.assert_not_called()

    def test_naive_deadline(self):

        deadline = (
            self.now.replace(tzinfo=None)
            + timedelta(seconds=60)
        ).isoformat()

        with self.assertRaises(SystemExit):
            self.run_guest([deadline])

        self.opener.open.assert_not_called()

    def test_malformed_deadline(self):

        with self.assertRaises(SystemExit):
            self.run_guest(["not-a-deadline"])

        self.opener.open.assert_not_called()

    def test_expiry_during_request_preparation(self):

        deadline = self.now + timedelta(seconds=10)

        with patch(
            "datetime.datetime",
            wraps=datetime,
        ) as clock:

            clock.now.side_effect = [
                self.now,
                deadline,
            ]

            with self.assertRaises(SystemExit):
                self.run_guest([deadline.isoformat()])

        self.assertEqual(clock.now.call_count, 2)

        self.opener.open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
