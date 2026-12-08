import json
import sys
import hashlib
import urllib.request
import urllib.parse
import urllib.error

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

REPORT_DIR.mkdir(parents=True, exist_ok=True)

DNS_API = "https://cloudflare-dns.com/dns-query"

DNS_RECORDS = {
    "A": 1,
    "AAAA": 28,
    "MX": 15,
    "NS": 2,
    "TXT": 16,
    "CNAME": 5
}

DNS_STATUS = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED"
}


def validate_domain(domain):

    domain = domain.strip().rstrip(".")

    if not domain:
        raise ValueError("Domain name cannot be empty.")

    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Invalid internationalized domain name.")

    if len(domain) > 253:
        raise ValueError("Domain name is too long.")

    try:
        import ipaddress
        ipaddress.ip_address(domain)
        raise ValueError("Please provide a domain name, not an IP address.")
    except ValueError as error:
        if str(error).startswith("Please provide"):
            raise

    labels = domain.split(".")

    if len(labels) < 2:
        raise ValueError("Provide a fully qualified domain name.")

    for label in labels:

        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(
                char.isalnum() or char == "-"
                for char in label
            )
        ):
            raise ValueError("Invalid domain name format.")

    return domain


def query_dns(domain, record_type):

    params = urllib.parse.urlencode({
        "name": domain,
        "type": record_type
    })

    url = f"{DNS_API}?{params}"

    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "UNKNOWN-X-DNS-Intelligence/1.0"
        }
    )

    with urllib.request.urlopen(request, timeout=20) as response:

        return json.loads(
            response.read().decode("utf-8")
        )


def analyze_record(domain, record_type):

    try:

        response = query_dns(domain, record_type)

        status_code = response.get("Status", -1)

        result = {
            "record_type": record_type,
            "status_code": status_code,
            "status": DNS_STATUS.get(
                status_code,
                "UNKNOWN"
            ),
            "records": [],
            "error": None
        }

        for answer in response.get("Answer", []):

            result["records"].append({
                "name": answer.get("name"),
                "type": answer.get("type"),
                "ttl": answer.get("TTL"),
                "data": answer.get("data")
            })

        if status_code != 0:
            result["error"] = DNS_STATUS.get(
                status_code,
                "DNS_QUERY_FAILED"
            )

        return result

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError
    ) as error:

        return {
            "record_type": record_type,
            "status": "QUERY_FAILED",
            "records": [],
            "error": str(error)
        }


def analyze_domain(domain):

    domain = validate_domain(domain)

    print("\nQuerying DNS records...")

    dns_results = {}

    for record_type in DNS_RECORDS:

        print(f"Checking {record_type} record...")

        dns_results[record_type] = analyze_record(
            domain,
            record_type
        )

    successful_queries = sum(
        1
        for result in dns_results.values()
        if result.get("status") in ("NOERROR", "NXDOMAIN")
    )

    total_records = sum(
        len(result.get("records", []))
        for result in dns_results.values()
    )

    report = {
        "platform": "UNKNOWN-X",
        "analysis_type": "DNS_INTELLIGENCE",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "queried_domain": domain,
        "dns_provider": "Cloudflare DNS-over-HTTPS",
        "dns_endpoint": DNS_API,
        "summary": {
            "total_record_types_checked": len(DNS_RECORDS),
            "successful_dns_queries": successful_queries,
            "total_records_found": total_records
        },
        "dns_records": dns_results,
        "limitations": [
            "DNS records can change over time.",
            "DNS responses may be cached.",
            "Missing records do not prove a domain is malicious.",
            "DNS records do not identify the individual domain owner.",
            "TXT records may contain verification or email security policies.",
            "This module performs DNS lookups only; it does not connect to the domain website."
        ]
    }

    return report


def save_report(report):

    domain_name = report["queried_domain"].replace(".", "_")

    report_path = (
        REPORT_DIR / f"{domain_name}_dns_report.json"
    )

    checksum_path = (
        REPORT_DIR / f"{domain_name}_dns_report.json.sha256"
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
            "Usage: python core/dns_intelligence.py <DOMAIN>"
        )

        return 1

    domain = sys.argv[1]

    print("\nUNKNOWN-X DNS INTELLIGENCE")
    print("=" * 45)

    try:

        report = analyze_domain(domain)

        report_path, checksum = save_report(report)

        print("\nDNS ANALYSIS RESULTS")
        print("=" * 45)

        print(
            json.dumps(
                report,
                indent=4,
                ensure_ascii=False
            )
        )

        print("\nReport:", report_path)
        print("SHA-256:", checksum)

        print("\nDNS ANALYSIS COMPLETED")

        return 0

    except (
        ValueError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError
    ) as error:

        print("\nDNS ANALYSIS FAILED")
        print("Reason:", error)

        return 1


if __name__ == "__main__":
    sys.exit(main())
