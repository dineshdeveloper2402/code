import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import sys
import urllib.parse

from datetime import datetime, timezone
from pathlib import Path


# ============================================================
# UNKNOWN-X URL REDIRECT & CHAIN INTELLIGENCE
# VERSION: 22.6.4.1
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

REPORT_DIR.mkdir(parents=True, exist_ok=True)

MAX_REDIRECTS = 10
REQUEST_TIMEOUT = 10
MAX_URL_LENGTH = 4096

REDIRECT_CODES = {
    301, 302, 303, 307, 308
}


# ============================================================
# TIMESTAMP
# ============================================================

def utc_timestamp():

    return datetime.now(
        timezone.utc
    ).isoformat()


# ============================================================
# URL VALIDATION
# ============================================================

def validate_url(url):

    if not isinstance(url, str):
        raise ValueError("URL must be a string.")

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if len(url) > MAX_URL_LENGTH:
        raise ValueError("URL exceeds maximum length.")

    if any(ord(c) < 32 for c in url):
        raise ValueError("Invalid control character.")

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as error:
        raise ValueError(f"Invalid URL: {error}")

    scheme = parsed.scheme.lower()

    if scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS are allowed.")

    if not parsed.hostname:
        raise ValueError("Hostname missing.")

    if parsed.username or parsed.password:
        raise ValueError("URL credentials are blocked.")

    hostname = parsed.hostname.rstrip(".")

    if not hostname:
        raise ValueError("Invalid hostname.")

    if "%" in hostname:
        raise ValueError("Scoped IP addresses are blocked.")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid port.")

    if port is None:
        port = 443 if scheme == "https" else 80

    if not 1 <= port <= 65535:
        raise ValueError("Invalid port.")

    return url, parsed, port


# ============================================================
# CANONICAL URL NORMALIZATION
# ============================================================

def canonicalize_url(url):

    url, parsed, port = validate_url(url)

    scheme = parsed.scheme.lower()

    hostname = parsed.hostname.rstrip(".").lower()

    try:
        hostname = ipaddress.ip_address(
            hostname
        ).compressed

    except ValueError:

        try:
            hostname = hostname.encode(
                "idna"
            ).decode("ascii").lower()

        except UnicodeError:
            raise ValueError("Invalid international hostname.")

    if ":" in hostname:
        display_host = f"[{hostname}]"
    else:
        display_host = hostname

    default_port = (
        443 if scheme == "https" else 80
    )

    if port == default_port:
        netloc = display_host
    else:
        netloc = f"{display_host}:{port}"

    path = parsed.path or "/"

    return urllib.parse.urlunsplit((
        scheme,
        netloc,
        path,
        parsed.query,
        ""
    ))


# ============================================================
# PUBLIC DNS VALIDATION
# ============================================================

def resolve_public_ip(hostname, port):

    try:

        try:

            direct_ip = ipaddress.ip_address(hostname)

            addresses = [direct_ip]

        except ValueError:

            results = socket.getaddrinfo(
                hostname,
                port,
                type=socket.SOCK_STREAM
            )

            addresses = []

            for result in results:

                address = ipaddress.ip_address(
                    result[4][0]
                )

                if address not in addresses:
                    addresses.append(address)

        if not addresses:
            raise ValueError("No DNS addresses returned.")

        for address in addresses:

            if not address.is_global:
                raise ValueError(
                    f"Non-public destination blocked: {address}"
                )

        return str(addresses[0])

    except socket.gaierror as error:

        raise ValueError(
            f"DNS resolution failed: {error}"
        )


# ============================================================
# PINNED HTTP CONNECTION
# ============================================================

class PinnedHTTPConnection(
    http.client.HTTPConnection
):

    def __init__(
        self,
        hostname,
        ip,
        port,
        timeout
    ):

        super().__init__(
            hostname,
            port=port,
            timeout=timeout
        )

        self.pinned_ip = ip

    def connect(self):

        self.sock = socket.create_connection(
            (self.pinned_ip, self.port),
            self.timeout
        )


class PinnedHTTPSConnection(
    http.client.HTTPSConnection
):

    def __init__(
        self,
        hostname,
        ip,
        port,
        timeout
    ):

        super().__init__(
            hostname,
            port=port,
            timeout=timeout,
            context=ssl.create_default_context()
        )

        self.pinned_ip = ip

    def connect(self):

        raw_socket = socket.create_connection(
            (self.pinned_ip, self.port),
            self.timeout
        )

        try:

            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host
            )

        except Exception:

            raw_socket.close()
            raise


# ============================================================
# SINGLE HTTP REQUEST
# ============================================================

def request_once(url):

    url, parsed, port = validate_url(url)

    hostname = parsed.hostname.rstrip(".")

    destination_ip = resolve_public_ip(
        hostname,
        port
    )

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    if parsed.scheme.lower() == "https":

        connection = PinnedHTTPSConnection(
            hostname,
            destination_ip,
            port,
            REQUEST_TIMEOUT
        )

    else:

        connection = PinnedHTTPConnection(
            hostname,
            destination_ip,
            port,
            REQUEST_TIMEOUT
        )

    if ":" in hostname:
        host_header = f"[{hostname}]"
    else:
        host_header = hostname

    default_port = (
        443 if parsed.scheme.lower() == "https"
        else 80
    )

    if port != default_port:
        host_header += f":{port}"

    try:

        connection.request(
            "GET",
            path,
            headers={
                "Host": host_header,
                "User-Agent": "UNKNOWN-X/22.6.4.1",
                "Range": "bytes=0-0",
                "Accept": "*/*",
                "Connection": "close"
            }
        )

        response = connection.getresponse()

        result = {
            "status_code": response.status,
            "reason": response.reason,
            "location": response.getheader("Location"),
            "destination_ip": destination_ip,
            "content_type": response.getheader("Content-Type"),
            "server": response.getheader("Server")
        }

        response.close()

        return result

    finally:

        connection.close()


# ============================================================
# REDIRECT CHAIN ANALYSIS
# ============================================================

def analyze_redirect_chain(start_url):

    start_url, _, _ = validate_url(start_url)

    current_url = start_url

    visited = {
        canonicalize_url(current_url)
    }

    chain = []

    redirects_followed = 0

    status = "COMPLETED"

    loop_detected = False

    final_url = current_url

    for step in range(MAX_REDIRECTS + 1):

        try:

            response = request_once(
                current_url
            )

        except Exception as error:

            status = "REQUEST_FAILED"

            chain.append({
                "step": step + 1,
                "url": current_url,
                "error": str(error)
            })

            break

        entry = {
            "step": step + 1,
            "url": current_url,
            "status_code": response["status_code"],
            "status_reason": response["reason"],
            "destination_ip": response["destination_ip"],
            "content_type": response["content_type"],
            "server": response["server"],
            "redirect_location": response["location"]
        }

        chain.append(entry)

        final_url = current_url

        if response["status_code"] not in REDIRECT_CODES:

            status = "COMPLETED"
            break

        location = response["location"]

        if not location:

            status = "REDIRECT_WITHOUT_LOCATION"
            break

        next_url = urllib.parse.urljoin(
            current_url,
            location
        )

        try:

            next_url, _, _ = validate_url(
                next_url
            )

            canonical_next = canonicalize_url(
                next_url
            )

        except ValueError as error:

            status = "BLOCKED_REDIRECT"

            entry["redirect_error"] = str(error)

            break

        # ----------------------------------------------------
        # REDIRECT LOOP DETECTION
        # ----------------------------------------------------

        if canonical_next in visited:

            loop_detected = True

            status = "REDIRECT_LOOP_DETECTED"

            final_url = canonical_next

            entry["loop_target"] = canonical_next

            break

        # ----------------------------------------------------
        # MAXIMUM REDIRECT LIMIT
        # ----------------------------------------------------

        if redirects_followed >= MAX_REDIRECTS:

            status = "MAX_REDIRECT_LIMIT_REACHED"

            break

        redirects_followed += 1

        visited.add(canonical_next)

        current_url = next_url

    return {

        "status": status,

        "start_url": start_url,

        "final_url": final_url,

        "redirect_count": redirects_followed,

        "loop_detected": loop_detected,

        "maximum_redirects": MAX_REDIRECTS,

        "chain": chain

    }


# ============================================================
# REPORT GENERATION
# ============================================================

def generate_report(result):

    report = {

        "platform": "UNKNOWN-X",

        "module": "URL_REDIRECT_CHAIN_INTELLIGENCE",

        "module_version": "22.6.4.1",

        "generated_at": utc_timestamp(),

        "analysis": result,

        "limitations": [

            "The destination server receives an HTTP request.",

            "Response bodies are not intentionally read or stored.",

            "The server may ignore the Range header.",

            "Only publicly routable IP destinations are allowed.",

            "DNS results are validated before connection.",

            "Connections use a resolved IP address.",

            "Redirect count is limited.",

            "Redirect analysis does not prove maliciousness."

        ]

    }

    report_id = hashlib.sha256(
        result["start_url"].encode("utf-8")
    ).hexdigest()[:16]

    report_path = (
        REPORT_DIR /
        f"{report_id}_redirect_report.json"
    )

    with open(
        report_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    with open(report_path, "rb") as file:

        checksum = hashlib.sha256(
            file.read()
        ).hexdigest()

    checksum_path = Path(
        str(report_path) + ".sha256"
    )

    with open(
        checksum_path,
        "w",
        encoding="utf-8"
    ) as file:

        file.write(checksum + "\n")

    return {

        "report_path": str(report_path),

        "checksum_path": str(checksum_path),

        "sha256": checksum

    }


# ============================================================
# MAIN
# ============================================================

def main():

    if len(sys.argv) != 2:

        print(
            "Usage: python core/url_redirect_intelligence.py <URL>"
        )

        sys.exit(1)

    url = sys.argv[1]

    print(
        "\nUNKNOWN-X URL REDIRECT & CHAIN INTELLIGENCE"
    )

    print("=" * 55)

    try:

        print("\n[1] URL VALIDATION")

        validate_url(url)

        print("URL Validation: PASS")

        print("\n[2] REDIRECT CHAIN ANALYSIS")

        result = analyze_redirect_chain(url)

        print("Status:", result["status"])

        print(
            "Redirect Count:",
            result["redirect_count"]
        )

        print(
            "Loop Detected:",
            result["loop_detected"]
        )

        print("\nREDIRECT HISTORY")

        for item in result["chain"]:

            print("\nStep:", item["step"])

            print("URL:", item["url"])

            if "status_code" in item:

                print(
                    "HTTP Status:",
                    item["status_code"]
                )

                print(
                    "Destination IP:",
                    item["destination_ip"]
                )

            if "error" in item:

                print("Error:", item["error"])

        print("\nFinal URL:", result["final_url"])

        print("\n[3] REPORT GENERATION")

        saved = generate_report(result)

        print("Report:", saved["report_path"])

        print("Checksum:", saved["checksum_path"])

        print("SHA-256:", saved["sha256"])

        print("\n" + "=" * 55)

        print("UNKNOWN-X REDIRECT ANALYSIS COMPLETED")

        print("=" * 55)

    except ValueError as error:

        print("\nVALIDATION ERROR:", error)

        sys.exit(1)

    except KeyboardInterrupt:

        print("\nAnalysis interrupted.")

        sys.exit(1)

    except Exception as error:

        print("\nUNKNOWN-X ERROR:", error)

        sys.exit(1)


if __name__ == "__main__":

    main()
