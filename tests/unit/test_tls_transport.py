"""Actual loopback HTTPS authorization transport tests.

Uses real TLS connections and temporary certificate
authorities. No production services are contacted.
"""

import ipaddress
import os
import ssl
import threading
import unittest

from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from cryptography import x509

from cryptography.hazmat.primitives import (
    hashes,
    serialization,
)

from cryptography.hazmat.primitives.asymmetric import ec

from cryptography.x509.oid import (
    NameOID,
    ExtendedKeyUsageOID,
)

import test_boxlite_adapter as fixture

from sentinel_toolkit.client.transport import AuthorizationClient

from sentinel_toolkit.errors import AuthorizationBlocked

from sentinel_toolkit.profiles.virtuals_v1 import ENDPOINT

from sentinel_toolkit.verification.codec import parse_response

from sentinel_toolkit.verification.verifier import verify_response


API_KEY = "synthetic-phase8d-test-key"
WORKFORCE = "synthetic-phase8d-workforce"


def name(value):

    return x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            value,
        )
    ])


def create_ca(label):

    key = ec.generate_private_key(ec.SECP256R1())

    now = datetime.now(timezone.utc)

    subject = name(label)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=7))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(
            x509.BasicConstraints(
                ca=True,
                path_length=0,
            ),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                key.public_key()
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    return key, certificate


def create_leaf(
    ca_key,
    ca_certificate,
    *,
    wrong_identity=False,
    expired=False,
    future=False,
    wrong_purpose=False,
):

    key = ec.generate_private_key(ec.SECP256R1())

    now = datetime.now(timezone.utc)

    start = now - timedelta(hours=1)
    end = now + timedelta(days=1)

    if expired:
        start = now - timedelta(days=2)
        end = now - timedelta(days=1)

    if future:
        start = now + timedelta(days=1)
        end = now + timedelta(days=2)

    identity = (
        x509.DNSName("wrong.example.invalid")
        if wrong_identity
        else x509.IPAddress(
            ipaddress.ip_address("127.0.0.1")
        )
    )

    purpose = (
        ExtendedKeyUsageOID.CLIENT_AUTH
        if wrong_purpose
        else ExtendedKeyUsageOID.SERVER_AUTH
    )

    certificate = (
        x509.CertificateBuilder()
        .subject_name(name("Synthetic TLS endpoint"))
        .issuer_name(ca_certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(
            x509.BasicConstraints(
                ca=False,
                path_length=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([identity]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([purpose]),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    return key, certificate


class LocalHandler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def handle_request(self):

        length = int(
            self.headers.get("Content-Length", "0")
        )

        body = self.rfile.read(length)

        self.server.observed_requests.append({
            "method": self.command,
            "path": self.path,
            "api_key": self.headers.get("X-API-Key"),
            "body": body,
        })

        status, response, location = (
            self.server.response
        )

        self.send_response(status)

        self.send_header(
            "Content-Type",
            "application/json",
        )

        if location is not None:
            self.send_header("Location", location)

        self.send_header(
            "Content-Length",
            str(len(response)),
        )

        self.end_headers()

        try:
            self.wfile.write(response)

        except (BrokenPipeError, ConnectionResetError):
            pass

    do_POST = handle_request
    do_GET = handle_request


@contextmanager
def serve(response, tls_context=None):

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        LocalHandler,
    )

    server.observed_requests = []
    server.response = response

    try:

        if tls_context is not None:

            server.socket = tls_context.wrap_socket(
                server.socket,
                server_side=True,
            )

        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )

        thread.start()

        try:
            yield server

        finally:
            server.shutdown()
            thread.join(timeout=5)

    finally:
        server.server_close()


class TLSTransportTests(unittest.TestCase):

    def setUp(self):

        self.fx = fixture.BoxLiteAdapterTests(
            methodName="test_valid_allow"
        )

        self.addCleanup(self.fx.doCleanups)

        self.fx.setUp()

        self.directory = Path(
            self.fx.directory.name
        )

        self.ca_key, self.ca_certificate = create_ca(
            "Synthetic trusted root"
        )

        self.ca_path = self.directory / "trusted-ca.pem"

        self.ca_path.write_bytes(
            self.ca_certificate.public_bytes(
                serialization.Encoding.PEM
            )
        )

        self.empty_ca_directory = (
            self.directory / "empty-ca-directory"
        )

        self.empty_ca_directory.mkdir(mode=0o700)

    def tls_context(self, *, untrusted=False, **options):

        if untrusted:
            ca_key, ca_certificate = create_ca(
                "Synthetic untrusted root"
            )
        else:
            ca_key = self.ca_key
            ca_certificate = self.ca_certificate

        key, certificate = create_leaf(
            ca_key,
            ca_certificate,
            **options,
        )

        certificate_path = self.directory / "server.pem"
        key_path = self.directory / "server-key.pem"

        certificate_path.write_bytes(
            certificate.public_bytes(
                serialization.Encoding.PEM
            )
            + ca_certificate.public_bytes(
                serialization.Encoding.PEM
            )
        )

        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

        key_path.chmod(0o600)

        context = ssl.SSLContext(
            ssl.PROTOCOL_TLS_SERVER
        )

        context.minimum_version = ssl.TLSVersion.TLSv1_2

        context.load_cert_chain(
            certfile=str(certificate_path),
            keyfile=str(key_path),
        )

        return context

    def client(self, server):

        # Scope temporary CA configuration to this
        # test process. Do not modify system trust.
        with patch.dict(
            os.environ,
            {
                "SSL_CERT_FILE": str(self.ca_path),
                "SSL_CERT_DIR": str(
                    self.empty_ca_directory
                ),
            },
        ):

            return AuthorizationClient(
                base_url=(
                    f"https://127.0.0.1:{server.server_port}"
                ),
                api_key=API_KEY,
                timeout=3,
            )

    def request(self, server):

        return self.client(server).request_decision(
            context=self.fx.context,
            workforce_id=WORKFORCE,
        )

    def valid_response(self):

        return (
            200,
            self.fx.signed(),
            None,
        )

    def assert_tls_rejected(self, **options):

        with serve(
            self.valid_response(),
            self.tls_context(**options),
        ) as server:

            with self.assertRaises(AuthorizationBlocked):
                self.request(server)

            # The HTTP handler must never receive
            # the request after a failed TLS handshake.
            self.assertEqual(
                server.observed_requests,
                [],
            )

    def test_trusted_tls_signed_allow(self):

        raw = self.fx.signed()

        with serve(
            (200, raw, None),
            self.tls_context(),
        ) as server:

            received = self.request(server)

            self.assertEqual(received, raw)

            verified = verify_response(
                received,
                context=self.fx.context,
                trust=self.fx.trust,
            )

            self.assertEqual(
                verified.request_id,
                self.fx.context.request_id,
            )

            self.assertEqual(
                len(server.observed_requests),
                1,
            )

            request = server.observed_requests[0]

            self.assertEqual(request["method"], "POST")
            self.assertEqual(request["path"], ENDPOINT)
            self.assertEqual(request["api_key"], API_KEY)

            self.assertEqual(
                parse_response(request["body"]),
                {
                    "request_id":
                        self.fx.context.request_id,
                    "requesting_agent":
                        self.fx.context.agent_id,
                    "agent_id":
                        self.fx.context.agent_id,
                    "workforce_id": WORKFORCE,
                    "mode": "enforce",
                    "capability":
                        self.fx.context.capability,
                    "proposed_action":
                        self.fx.action,
                },
            )

    def test_trusted_tls_signed_deny(self):

        raw = self.fx.signed(
            decision="deny",
            capability_granted=False,
            execution_permit=None,
        )

        with serve(
            (200, raw, None),
            self.tls_context(),
        ) as server:

            received = self.request(server)

            self.assertEqual(received, raw)

            with self.assertRaises(AuthorizationBlocked):

                verify_response(
                    received,
                    context=self.fx.context,
                    trust=self.fx.trust,
                )

            self.assertEqual(
                len(server.observed_requests),
                1,
            )

    def test_untrusted_certificate_authority(self):

        self.assert_tls_rejected(untrusted=True)

    def test_wrong_certificate_identity(self):

        self.assert_tls_rejected(wrong_identity=True)

    def test_expired_certificate(self):

        self.assert_tls_rejected(expired=True)

    def test_future_certificate(self):

        self.assert_tls_rejected(future=True)

    def test_wrong_certificate_purpose(self):

        self.assert_tls_rejected(wrong_purpose=True)

    def test_https_same_origin_redirect_blocked(self):

        with serve(
            (307, b"", "/redirect-trap"),
            self.tls_context(),
        ) as server:

            with self.assertRaises(AuthorizationBlocked):
                self.request(server)

            self.assertEqual(
                len(server.observed_requests),
                1,
            )

            self.assertEqual(
                server.observed_requests[0]["path"],
                ENDPOINT,
            )

    def test_https_to_http_downgrade_blocked(self):

        with serve(
            (200, b"{}", None),
        ) as trap:

            location = (
                f"http://127.0.0.1:{trap.server_port}"
                "/credential-trap"
            )

            with serve(
                (307, b"", location),
                self.tls_context(),
            ) as server:

                with self.assertRaises(AuthorizationBlocked):
                    self.request(server)

                self.assertEqual(
                    len(server.observed_requests),
                    1,
                )

                self.assertEqual(
                    trap.observed_requests,
                    [],
                )

    def test_duplicate_json_over_valid_tls(self):

        with serve(
            (
                200,
                b'{"decision":"deny","decision":"allow"}',
                None,
            ),
            self.tls_context(),
        ) as server:

            with self.assertRaises(AuthorizationBlocked):
                self.request(server)

            self.assertEqual(
                len(server.observed_requests),
                1,
            )

    def test_https_service_unavailable(self):

        with serve(
            (503, b"{}", None),
            self.tls_context(),
        ) as server:

            with self.assertRaises(AuthorizationBlocked):
                self.request(server)

            self.assertEqual(
                len(server.observed_requests),
                1,
            )

    def test_oversized_https_response(self):

        with serve(
            (200, b"x" * 65537, None),
            self.tls_context(),
        ) as server:

            with self.assertRaises(AuthorizationBlocked):
                self.request(server)

            self.assertEqual(
                len(server.observed_requests),
                1,
            )


if __name__ == "__main__":
    unittest.main()
