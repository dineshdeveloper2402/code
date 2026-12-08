import ipaddress
import json
import hashlib
import hmac
import re
import os
import ssl
import tempfile
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agent.windows.collection_result_validator import (
    validate_collection_result,
)


MAX_PAYLOAD_BYTES = 2 * 1024 * 1024


def _reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")
        result[key] = value

    return result


def _reject_nonstandard_constant(value):
    raise ValueError("Non-standard JSON constant.")


class TelemetryReceiverError(Exception):
    """Raised when secure receiver configuration or operation fails."""


class _TelemetryHandler(BaseHTTPRequestHandler):

    server_version = "UNKNOWN-X-Receiver"
    sys_version = ""

    def log_message(self, format_string, *args):
        # Avoid logging telemetry contents or client request data.
        return

    def do_POST(self):

        if self.path != "/telemetry":
            self.send_error(404)
            return

        peer_certificate = self.connection.getpeercert(
            binary_form=True
        )

        if not peer_certificate:
            self.send_error(403)
            return

        actual_fingerprint = hashlib.sha256(
            peer_certificate
        ).hexdigest()

        if not any(
            hmac.compare_digest(actual_fingerprint, allowed)
            for allowed in self.server.expected_client_fingerprints
        ):
            self.send_error(403)
            return

        if self.headers.get_content_type() != "application/json":
            self.send_error(415)
            return

        if self.headers.get("Transfer-Encoding") is not None:
            self.send_error(400)
            return

        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_error(411)
            return

        if length <= 0 or length > MAX_PAYLOAD_BYTES:
            self.send_error(413)
            return

        try:
            raw = self.rfile.read(length)

            if len(raw) != length:
                self.send_error(400)
                return

            result = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_nonstandard_constant,
            )
            validate_collection_result(result)

            if not isinstance(result, dict):
                raise ValueError("Invalid telemetry document.")

        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            self.send_error(400)
            return

        except Exception:
            self.send_error(400)
            return

        try:
            self.server.store_telemetry(result)
        except Exception:
            self.send_error(500)
            return

        response = json.dumps({
            "status": "ACCEPTED",
        }).encode("utf-8")

        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(response)

    def do_GET(self):
        self.send_error(405)

    def do_PUT(self):
        self.send_error(405)

    def do_DELETE(self):
        self.send_error(405)


class SecureTelemetryReceiver:

    def __init__(
        self,
        server_certificate,
        server_private_key,
        client_ca_certificate,
        storage_directory,
        expected_client_fingerprints,
        host="127.0.0.1",
        port=8443,
    ):
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError(
                "Receiver host must be an explicit private IPv4 address."
            ) from exc

        if not isinstance(address, ipaddress.IPv4Address) or not (
            address.is_loopback
            or (
                address.is_private
                and not address.is_link_local
                and not address.is_reserved
                and not address.is_unspecified
                and not address.is_multicast
            )
        ):
            raise ValueError(
                "Receiver must bind to loopback or private IPv4."
            )

        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Invalid receiver port.")

        if (
            not isinstance(expected_client_fingerprints, (list, tuple, set))
            or not expected_client_fingerprints
            or any(
                not isinstance(value, str)
                or not re.fullmatch(r"[0-9a-fA-F]{64}", value)
                for value in expected_client_fingerprints
            )
        ):
            raise ValueError("Valid client certificate fingerprints are required.")

        self.expected_client_fingerprints = {
            value.lower() for value in expected_client_fingerprints
        }

        self.storage_directory = Path(storage_directory)

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(
            certfile=server_certificate,
            keyfile=server_private_key,
        )
        context.load_verify_locations(
            cafile=client_ca_certificate
        )

        self.httpd = ThreadingHTTPServer(
            (host, port),
            _TelemetryHandler,
        )

        self.httpd.daemon_threads = True
        self.httpd.expected_client_fingerprints = (
            self.expected_client_fingerprints
        )
        self.httpd.store_telemetry = self._store_telemetry
        self.httpd.socket = context.wrap_socket(
            self.httpd.socket,
            server_side=True,
        )

    def _store_telemetry(self, result):

        validate_collection_result(result)

        self.storage_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        filename = f"{uuid.uuid4()}.json"
        destination = self.storage_directory / filename

        payload = json.dumps(
            result,
            ensure_ascii=False,
            indent=2,
            allow_nan=False,
        ).encode("utf-8")

        descriptor, temporary_path = tempfile.mkstemp(
            prefix=".incoming-",
            dir=self.storage_directory,
        )

        try:
            with os.fdopen(descriptor, "wb") as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())

            os.replace(temporary_path, destination)

        except Exception:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass
            raise

    def serve_forever(self, owner_authorized=False):

        if owner_authorized is not True:
            raise TelemetryReceiverError(
                "Explicit owner authorization is required."
            )

        self.httpd.serve_forever()

    def shutdown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
