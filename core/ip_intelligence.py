import hashlib
import ipaddress
import json
import sys

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

REPORT_DIR = BASE_DIR / "reports"


def analyze_ip(ip_value):

    try:
        address = ipaddress.ip_address(ip_value.strip())

    except ValueError:
        raise ValueError("Invalid IP address.")

    result = {
        "ip_address": str(address),
        "ip_version": address.version,
        "is_global": address.is_global,
        "is_private": address.is_private,
        "is_loopback": address.is_loopback,
        "is_reserved": address.is_reserved,
        "is_multicast": address.is_multicast,
        "is_link_local": address.is_link_local,
        "is_unspecified": address.is_unspecified
    }

    if address.is_loopback:
        category = "LOOPBACK"

    elif address.is_private:
        category = "PRIVATE"

    elif address.is_multicast:
        category = "MULTICAST"

    elif address.is_reserved:
        category = "RESERVED"

    elif address.is_link_local:
        category = "LINK_LOCAL"

    elif address.is_global:
        category = "PUBLIC_GLOBAL"

    else:
        category = "SPECIAL_OR_UNCLASSIFIED"

    result["classification"] = category

    result["limitations"] = [
        "IP classification does not identify a specific person.",
        "IP address alone cannot reveal device files or processes.",
        "Geolocation and ISP details require separate trusted data sources.",
        "Private IP addresses are not publicly routable."
    ]

    return result


def calculate_sha256(file_path):

    digest = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):

            digest.update(chunk)

    return digest.hexdigest()


def main():

    if len(sys.argv) != 2:

        print(
            "Usage: python core/ip_intelligence.py <IP_ADDRESS>"
        )

        return

    ip_value = sys.argv[1]

    try:

        result = analyze_ip(ip_value)

        report = {
            "platform": "UNKNOWN-X",
            "analysis_type": "IP_INTELLIGENCE",
            "analysis_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "result": result
        }

        REPORT_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        report_path = (
            REPORT_DIR / "ip_intelligence_report.json"
        )

        with open(
            report_path,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                report,
                file,
                indent=4
            )

        report_hash = calculate_sha256(report_path)

        hash_path = report_path.with_suffix(
            ".json.sha256"
        )

        with open(
            hash_path,
            "w",
            encoding="utf-8"
        ) as file:

            file.write(
                f"{report_hash}  {report_path.name}\n"
            )

        print("\nUNKNOWN-X IP INTELLIGENCE ENGINE")
        print("=" * 45)

        for key, value in result.items():

            if key != "limitations":

                print(f"{key}: {value}")

        print("\nReport:", report_path)
        print("SHA-256:", report_hash)

        print("\nIP ANALYSIS COMPLETED")

    except ValueError as error:

        print("IP ANALYSIS FAILED:", error)


if __name__ == "__main__":
    main()
