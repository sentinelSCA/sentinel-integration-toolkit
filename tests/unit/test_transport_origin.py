"""Origin grammar regressions; no network or production credentials."""
import unittest
from unittest.mock import patch

from sentinel_toolkit.client.transport import AuthorizationClient, validate_base_url
from sentinel_toolkit.errors import AuthorizationBlocked


class OriginGrammarTests(unittest.TestCase):
    def rejected(self, *origins, loopback=False):
        for origin in origins:
            with self.subTest(origin=origin):
                with self.assertRaises(AuthorizationBlocked):
                    validate_base_url(origin, allow_loopback_http=loopback)

    def test_bracket_suffix_rejected(self):
        self.rejected('https://[::1]suffix', 'https://[::1]suffix:443',
                      'http://[::1]suffix', loopback=True)

    def test_invalid_ipv6_rejected(self):
        self.rejected('https://[v1.foo]', 'https://[::gg]', 'https://::1',
                      'https://[fe80::1%25eth0]', 'https://[::1]:')

    def test_invalid_dns_labels_rejected(self):
        self.rejected('https://-foo.invalid', 'https://foo-.invalid',
                      'https://foo..invalid', 'https://foo_bar.invalid',
                      'https://foo.invalid..', 'https://' + 'a'*64 + '.invalid')

    def test_invalid_ports_rejected(self):
        self.rejected('https://example.invalid:+443', 'https://example.invalid:000443',
                      'https://example.invalid:65536', 'https://[::1]:0')

    def test_ambiguous_numeric_addresses_rejected(self):
        self.rejected('https://127.1', 'https://2130706433',
                      'https://0177.0.0.1', 'https://127.0.0.1.',
                      'https://0x7f000001', 'https://0x7f.0.0.1')

    def test_ordinary_https_origins(self):
        for source, expected in (
            ('HTTPS://Example.invalid:443/', 'https://Example.invalid:443'),
            ('https://127.0.0.1:8443', 'https://127.0.0.1:8443'),
            ('https://[2001:DB8::1]:8443/', 'https://[2001:DB8::1]:8443'),
            ('https://localhost', 'https://localhost'),
            ('https://example.invalid.', 'https://example.invalid.'),
        ):
            with self.subTest(source=source):
                self.assertEqual(validate_base_url(source), expected)

    def test_loopback_is_still_exact_and_opt_in(self):
        self.assertEqual(validate_base_url('http://[::1]:8080/', allow_loopback_http=True),
                         'http://[::1]:8080')
        self.rejected('http://[::1]', 'http://127.0.0.1')
        self.rejected('http://localhost', 'http://127.1', 'http://127.0.0.2',
                      'http://[0:0:0:0:0:0:0:1]', loopback=True)

    def test_invalid_origin_stops_before_transport_setup(self):
        with patch('sentinel_toolkit.client.transport.urllib.request.build_opener') as opener:
            with self.assertRaises(AuthorizationBlocked):
                AuthorizationClient(base_url='https://[::1]suffix', api_key='synthetic-test-key')
            opener.assert_not_called()
