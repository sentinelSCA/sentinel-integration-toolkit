import unittest

from sentinel_toolkit.errors import AuthorizationBlocked
from sentinel_toolkit.verification.codec import (
    canonical_json,
    parse_response,
    sha256_hex,
)


class CodecTests(unittest.TestCase):

    def test_canonical_order(self):
        self.assertEqual(
            canonical_json({"z": 2, "a": 1}),
            b'{"a":1,"z":2}',
        )

    def test_nested_order(self):
        self.assertEqual(
            canonical_json({"b": {"z": 1, "a": 2}}),
            b'{"b":{"a":2,"z":1}}',
        )

    def test_unicode(self):
        self.assertEqual(
            canonical_json({"name": "Ghana 🇬🇭"}),
            '{"name":"Ghana 🇬🇭"}'.encode("utf-8"),
        )

    def test_sha256(self):
        self.assertEqual(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223"
            "b00361a396177a9cb410ff61f20015ad",
        )

    def test_valid_response(self):
        self.assertEqual(
            parse_response(b'{"decision":"allow"}'),
            {"decision": "allow"},
        )

    def test_duplicate_key(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(
                b'{"decision":"deny","decision":"allow"}'
            )

    def test_nested_duplicate(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(b'{"action":{"x":1,"x":2}}')

    def test_nan(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(b'{"value":NaN}')

    def test_infinity(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(b'{"value":Infinity}')

    def test_numeric_overflow(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(b'{"value":1e999}')

    def test_invalid_utf8(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(b'\xff')

    def test_non_object(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(b'["allow"]')

    def test_empty_response(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(b"")

    def test_oversized_response(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(b"x" * 65537)

    def test_non_string_key(self):
        with self.assertRaises(AuthorizationBlocked):
            canonical_json({1: "invalid"})

    def test_invalid_type(self):
        with self.assertRaises(AuthorizationBlocked):
            canonical_json({"value": object()})

    def test_invalid_surrogate(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(b'{"value":"\\ud800"}')

    def test_trailing_data(self):
        with self.assertRaises(AuthorizationBlocked):
            parse_response(b'{"decision":"allow"}{}')


if __name__ == "__main__":
    unittest.main()
