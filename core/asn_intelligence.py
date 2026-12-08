import ipaddress
import json
import sys
import urllib.request
import urllib.parse
import urllib.error
import hashlib

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

REPORT_DIR.mkdir(parents=True, exist_ok=True)

API_BASE = "https://stat.ripe.net/data"

SOURCE_APP = "UNKNOWN_X"


def fetch_json(endpoint, resource):

    params = urllib.parse.urlencode({
        "resource": resource,
        "sourceapp": SOURCE_APP
    })

    url = f"{API_BASE}/{endpoint}/data.json?{params}"

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "UNKNOWN-X-ASN-Intelligence/1.0",
            "Accept": "application/json"
        }
    )

    with urllib.request.urlopen(request, timeout=25) as response:
        return json.loads(response.read().decode("utf-8"))


def get_network_information(ip_address):

    response = fetch_json(
        "network-info",
        ip_address
    )

    if response.get("status") != "ok":
        raise RuntimeError(
            "RIPEstat network information lookup failed."
        )

    data = response.get("data", {})

    return {
        "prefix": data.get("prefix"),
        "asns": data.get("asns", []),
        "query_time": data.get("query_time"),
        "latest_time": data.get("latest_time"),
        "authoritative_rir": data.get("authoritative_rir")
    }


def get_asn_overview(asn):

    resource = f"AS{asn}"

    response = fetch_json(
        "as-overview",
        resource
    )

    if response.get("status") != "ok":
        return {
            "asn": resource,
            "lookup_status": "FAILED",
            "details": response.get("messages", [])
        }

    data = response.get("data", {})

    return {
        "asn": resource,
        "lookup_status": "SUCCESS",
        "holder": data.get("holder"),
        "announced": data.get("announced"),
        "type": data.get("type"),
        "country": data.get("country"),
        "registry": data.get("registry"),
        "abuse_contacts": data.get("abuse_contacts", [])
    }


def analyze_ip(ip_text):

    try:
        ip_obj = ipaddress.ip_address(ip_text)

    except ValueError:
        raise ValueError("Invalid IPv4 or IPv6 address.")

    if not ip_obj.is_global:
        raise ValueError(
            "ASN lookup supports globally routable IP addresses only."
        )

    network_info = get_network_information(str(ip_obj))

    asn_list = network_info.get("asns", [])

    asn_details = []

    for asn in asn_list:

        try:
            details = get_asn_overview(asn)
            asn_details.append(details)

        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            json.JSONDecodeError,
            RuntimeError
        ) as error:

            asn_details.append({
                "asn": f"AS{asn}",
                "lookup_status": "FAILED",
                "error": str(error)
            })

    report = {
        "platform": "UNKNOWN-X",
        "analysis_type": "ASN_INTELLIGENCE",
        "generated_at": datetime.now(timezone.utc).isoformat(),

        "queried_ip": str(ip_obj),
        "ip_version": ip_obj.version,

        "routing_information": {
            "announced_prefix": network_info.get("prefix"),
            "origin_asns": [
                f"AS{asn}" for asn in asn_list
            ],
            "query_time": network_info.get("query_time"),
            "latest_time": network_info.get("latest_time"),
            "authoritative_rir": network_info.get(
                "authoritative_rir"
            )
        },

        "asn_details": asn_details,

        "data_source": "RIPEstat Data API",

        "limitations": [
            "ASN information represents public routing data.",
            "Multiple origin ASNs may be returned.",
            "Routing information can change over time.",
            "ASN ownership does not identify an individual device user.",
            "Country represents registration or routing metadata, not precise geolocation.",
            "API data availability and freshness depend on RIPEstat."
        ]
    }

    return report


def save_report(report):

    ip_name = (
        report["queried_ip"]
        .replace(".", "_")
        .replace(":", "_")
    )

    report_path = (
        REPORT_DIR / f"{ip_name}_asn_report.json"
    )

    checksum_path = (
        REPORT_DIR / f"{ip_name}_asn_report.json.sha256"
    )

    content = json.dumps(
        report,
        indent=4,
        ensure_ascii=False
    )

    report_path.write_text(
        content,
        encoding="utf-8"
    )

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

        print(
            "Usage: python core/asn_intelligence.py <IP_ADDRESS>"
        )

        return 1

    ip_text = sys.argv[1]

    print("\nUNKNOWN-X ASN INTELLIGENCE")
    print("=" * 45)

    try:

        report = analyze_ip(ip_text)

        report_path, checksum = save_report(report)

        print(
            json.dumps(
                report,
                indent=4,
                ensure_ascii=False
            )
        )

        print("\nReport:", report_path)
        print("SHA-256:", checksum)

        print("\nASN ANALYSIS COMPLETED")

        return 0

    except (
        ValueError,
        RuntimeError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError
    ) as error:

        print("\nASN ANALYSIS FAILED")
        print("Reason:", error)

        return 1


if __name__ == "__main__":
    sys.exit(main())
