import json
import re
import hashlib
import sys
import ipaddress

from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORTS_DIR = BASE_DIR / "reports"

MAX_BYTES = 20 * 1024 * 1024

# IPv4 pattern
IP_PATTERN = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
)

# URL pattern
URL_PATTERN = re.compile(
    r"https?://[^\s\"'<>]+",
    re.IGNORECASE
)

# Domain pattern
DOMAIN_PATTERN = re.compile(
    r"(?<![@\w-])"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}"
)

# Email pattern
EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}\b"
)

# Hash patterns
HASH_PATTERN = re.compile(
    r"(?i)(?<![a-f0-9])"
    r"(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})"
    r"(?![a-f0-9])"
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def valid_ipv4(value):
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def extract_iocs(data):

    text = data.decode("utf-8", errors="ignore")

    urls = sorted(set(URL_PATTERN.findall(text)))

    ipv4 = sorted({
        value for value in IP_PATTERN.findall(text)
        if valid_ipv4(value)
    })

    emails = sorted(set(EMAIL_PATTERN.findall(text)))

    domains = set()

    for value in DOMAIN_PATTERN.findall(text):
        domains.add(value.lower())

    # Add domains found inside URLs
    for url in urls:
        match = re.search(
            r"https?://([^/:?#]+)",
            url,
            re.IGNORECASE
        )

        if match:
            host = match.group(1).lower()

            if not valid_ipv4(host):
                domains.add(host)

    # Remove domains that are already part of email addresses
    email_domains = {
        email.rsplit("@", 1)[1].lower()
        for email in emails
    }

    domains -= email_domains

    hashes = {
        "md5": [],
        "sha1": [],
        "sha256": []
    }

    for value in HASH_PATTERN.findall(text):
        value = value.lower()

        if len(value) == 32:
            hashes["md5"].append(value)

        elif len(value) == 40:
            hashes["sha1"].append(value)

        elif len(value) == 64:
            hashes["sha256"].append(value)

    return {
        "ipv4_addresses": ipv4,
        "domains": sorted(domains),
        "urls": urls,
        "email_addresses": emails,
        "hashes": {
            "md5": sorted(set(hashes["md5"])),
            "sha1": sorted(set(hashes["sha1"])),
            "sha256": sorted(set(hashes["sha256"]))
        }
    }


def main():

    if len(sys.argv) != 2:
        print(
            "Usage: python core/ioc_extractor.py <EVIDENCE_ID>"
        )
        sys.exit(1)

    evidence_id = sys.argv[1]

    try:

        with open(REGISTRY, "r", encoding="utf-8") as file:
            registry = json.load(file)

        if not isinstance(registry, dict):
            raise ValueError("Invalid registry structure.")

        records = registry.get("evidence", [])

        if not isinstance(records, list):
            raise ValueError("Invalid evidence records.")

        record = next(
            (
                item for item in records
                if isinstance(item, dict)
                and item.get("evidence_id") == evidence_id
            ),
            None
        )

        if record is None:
            raise ValueError("Evidence ID not found.")

        stored_name = record.get("stored_filename", "")

        if (
            not stored_name
            or Path(stored_name).name != stored_name
        ):
            raise ValueError("Invalid evidence filename.")

        evidence_path = EVIDENCE_DIR / stored_name

        if not evidence_path.is_file():
            raise FileNotFoundError("Evidence file not found.")

        with open(evidence_path, "rb") as file:
            data = file.read(MAX_BYTES + 1)

        truncated = len(data) > MAX_BYTES

        if truncated:
            data = data[:MAX_BYTES]

        indicators = extract_iocs(data)

        report = {
            "platform": "UNKNOWN-X",
            "analysis_type": "IOC_EXTRACTION",
            "evidence_id": evidence_id,
            "filename": stored_name,
            "analysis_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "bytes_scanned": len(data),
            "scan_truncated": truncated,
            "scanned_data_sha256": sha256(data),
            "ioc_count": {
                "ipv4_addresses": len(
                    indicators["ipv4_addresses"]
                ),
                "domains": len(indicators["domains"]),
                "urls": len(indicators["urls"]),
                "email_addresses": len(
                    indicators["email_addresses"]
                ),
                "md5": len(indicators["hashes"]["md5"]),
                "sha1": len(indicators["hashes"]["sha1"]),
                "sha256": len(indicators["hashes"]["sha256"])
            },
            "indicators": indicators,
            "limitations": [
                "Static IOC extraction only.",
                "Extracted indicators are not proof of compromise.",
                "Text decoding may miss indicators in binary data.",
                "Only the first 20 MB is examined.",
                "No network connections are made.",
                "Evidence files are never executed."
            ]
        }

        REPORTS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        report_path = REPORTS_DIR / (
            f"{evidence_id}_ioc_report.json"
        )

        with open(
            report_path,
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(report, file, indent=4)

        report_hash = hashlib.sha256(
            report_path.read_bytes()
        ).hexdigest()

        checksum_path = Path(str(report_path) + ".sha256")

        checksum_path.write_text(
            report_hash + "  " + report_path.name + "\n",
            encoding="utf-8"
        )

        print("\nUNKNOWN-X IOC EXTRACTION ENGINE")
        print("--------------------------------")

        print("Evidence ID:", evidence_id)
        print("Filename:", stored_name)
        print("Bytes Scanned:", len(data))
        print("Truncated:", truncated)

        print("\nIOC RESULTS")

        for category, count in report["ioc_count"].items():
            print(f"{category}: {count}")

        print("\nReport:", report_path)
        print("\nIOC EXTRACTION COMPLETED")

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        json.JSONDecodeError
    ) as error:

        print("IOC extraction failed:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
