import ipaddress
import json
import sys
import urllib.request
import urllib.error
import hashlib

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

REPORT_DIR.mkdir(parents=True, exist_ok=True)

BOOTSTRAP_URLS = {
    4: "https://data.iana.org/rdap/ipv4.json",
    6: "https://data.iana.org/rdap/ipv6.json",
}


def fetch_json(url):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "UNKNOWN-X-RDAP-Intelligence/1.0"}
    )

    with urllib.request.urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))


def find_rdap_server(ip_address):
    version = ip_address.version
    bootstrap = fetch_json(BOOTSTRAP_URLS[version])

    best_prefix_length = -1
    selected_server = None

    for service in bootstrap.get("services", []):
        if len(service) < 2:
            continue

        prefixes = service[0]
        servers = service[1]

        for prefix in prefixes:
            try:
                network = ipaddress.ip_network(prefix, strict=False)
            except ValueError:
                continue

            if ip_address.version != network.version:
                continue

            if ip_address in network:
                if network.prefixlen > best_prefix_length:
                    best_prefix_length = network.prefixlen
                    selected_server = servers[0] if servers else None

    if not selected_server:
        raise RuntimeError("No RDAP server found for this IP address.")

    return selected_server.rstrip("/")


def analyze_ip(ip_text):
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError:
        raise ValueError("Invalid IP address.")

    if not ip_obj.is_global:
        raise ValueError(
            "RDAP lookup is limited to globally routable IP addresses."
        )

    rdap_server = find_rdap_server(ip_obj)
    rdap_url = f"{rdap_server}/ip/{ip_obj}"

    data = fetch_json(rdap_url)

    start_address = data.get("startAddress")
    end_address = data.get("endAddress")

    network_range = []

    if start_address and end_address:
        try:
            network_range = [
                str(network)
                for network in ipaddress.summarize_address_range(
                    ipaddress.ip_address(start_address),
                    ipaddress.ip_address(end_address)
                )
            ]
        except ValueError:
            network_range = []

    entities = []

    for entity in data.get("entities", []):
        entities.append({
            "handle": entity.get("handle"),
            "roles": entity.get("roles", []),
            "object_class_name": entity.get("objectClassName")
        })

    report = {
        "platform": "UNKNOWN-X",
        "analysis_type": "RDAP_NETWORK_INTELLIGENCE",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "queried_ip": str(ip_obj),
        "ip_version": ip_obj.version,
        "rdap_server": rdap_server,
        "network_name": data.get("name"),
        "network_handle": data.get("handle"),
        "network_type": data.get("type"),
        "country": data.get("country"),
        "start_address": start_address,
        "end_address": end_address,
        "network_range": network_range,
        "ip_version_registered": data.get("ipVersion"),
        "status": data.get("status", []),
        "registration_events": data.get("events", []),
        "entities": entities,
        "asn_information": "NOT_PROVIDED_BY_IP_RDAP_RECORD",
        "limitations": [
            "RDAP registration data does not identify the current device user.",
            "Country information may be absent from the RDAP record.",
            "ASN information may require a separate BGP data source.",
            "Registration details do not prove who operated the IP at a specific time."
        ]
    }

    return report


def save_report(report):
    ip_name = report["queried_ip"].replace(":", "_").replace(".", "_")

    report_path = REPORT_DIR / f"{ip_name}_rdap_report.json"
    checksum_path = REPORT_DIR / f"{ip_name}_rdap_report.json.sha256"

    content = json.dumps(report, indent=4, ensure_ascii=False)

    report_path.write_text(content, encoding="utf-8")

    checksum = hashlib.sha256(
        report_path.read_bytes()
    ).hexdigest()

    checksum_path.write_text(
        checksum + "\n",
        encoding="utf-8"
    )

    return report_path, checksum


def main():
    if len(sys.argv) != 2:
        print("Usage: python core/rdap_intelligence.py <IP_ADDRESS>")
        return 1

    ip_text = sys.argv[1]

    print("\nUNKNOWN-X RDAP INTELLIGENCE")
    print("=" * 45)

    try:
        report = analyze_ip(ip_text)
        report_path, checksum = save_report(report)

        for key, value in report.items():
            print(f"{key}: {value}")

        print("\nReport:", report_path)
        print("SHA-256:", checksum)
        print("\nRDAP ANALYSIS COMPLETED")

        return 0

    except (ValueError, RuntimeError, urllib.error.URLError,
            TimeoutError, OSError, json.JSONDecodeError) as error:
        print("\nRDAP ANALYSIS FAILED")
        print("Reason:", error)
        return 1


if __name__ == "__main__":
    sys.exit(main())
