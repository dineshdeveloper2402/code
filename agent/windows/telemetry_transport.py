import json
import os
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPSHandler,
    HTTPRedirectHandler,
    Request,
    build_opener,
)

from agent.windows.windows_certificate_store_transport import (
    send_with_windows_certificate_store,
    WindowsCertificateTransportError,
)

from agent.windows.collection_result_validator import (
    validate_collection_result,
)


class TelemetryTransportError(Exception):
    """Raised when secure telemetry transport fails."""


MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
ACCEPTED_STATUS_CODES = {200, 201, 202}


class _NoRedirectHandler(HTTPRedirectHandler):

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class TelemetryTransport:

    def __init__(
        self,
        receiver_url,
        ca_certificate,
        client_certificate,
        client_private_key,
        timeout=15,
        windows_certificate_thumbprint=None,
    ):
        parsed = urlsplit(receiver_url)

        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise ValueError("A valid HTTPS receiver URL is required.")

        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("Invalid transport timeout.")

        self.receiver_url = receiver_url
        self.timeout = timeout
        self._windows_thumbprint = None

        if windows_certificate_thumbprint is not None:
            if os.name != "nt":
                raise ValueError(
                    "Windows Certificate Store transport requires Windows."
                )

            if not re.fullmatch(
                r"[A-Fa-f0-9]{40}",
                str(windows_certificate_thumbprint),
            ):
                raise ValueError("Invalid client certificate thumbprint.")

            self._windows_thumbprint = windows_certificate_thumbprint.upper()
            self._opener = None
            return

        context = ssl.create_default_context(
            purpose=ssl.Purpose.SERVER_AUTH,
            cafile=ca_certificate,
        )

        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED

        context.load_cert_chain(
            certfile=client_certificate,
            keyfile=client_private_key,
        )

        self._opener = build_opener(
            HTTPSHandler(context=context),
            _NoRedirectHandler(),
        )

    def send(self, collection_result, owner_authorized=False):

        if owner_authorized is not True:
            raise TelemetryTransportError(
                "Explicit owner authorization is required."
            )

        try:
            validate_collection_result(collection_result)
        except Exception as exc:
            raise TelemetryTransportError(
                "Collection result validation failed."
            ) from exc

        try:
            payload = json.dumps(
                collection_result,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise TelemetryTransportError(
                "Collection result serialization failed."
            ) from exc

        if not payload or len(payload) > MAX_PAYLOAD_BYTES:
            raise TelemetryTransportError(
                "Telemetry payload size is invalid."
            )

        request = Request(
            self.receiver_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )

        if self._windows_thumbprint is not None:
            try:
                status = send_with_windows_certificate_store(
                    self.receiver_url,
                    payload,
                    self._windows_thumbprint,
                    timeout=self.timeout,
                )
            except WindowsCertificateTransportError as exc:
                raise TelemetryTransportError(
                    f"Secure Windows certificate-store transport failed: {exc}"
                ) from exc

            return {
                "status": "SENT",
                "http_status": status,
                "bytes_sent": len(payload),
            }

        try:
            with self._opener.open(
                request,
                timeout=self.timeout,
            ) as response:

                if response.status not in ACCEPTED_STATUS_CODES:
                    raise TelemetryTransportError(
                        "Receiver rejected telemetry."
                    )

                return {
                    "status": "SENT",
                    "http_status": response.status,
                    "bytes_sent": len(payload),
                }

        except HTTPError as exc:
            raise TelemetryTransportError(
                f"Receiver returned HTTP status {exc.code}."
            ) from exc

        except (URLError, OSError, ssl.SSLError) as exc:
            raise TelemetryTransportError(
                "Secure telemetry connection failed."
            ) from exc
