import json
import re
import hashlib
import sys

from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORTS = BASE_DIR / "reports"

MIN_LENGTH = 4
MAX_BYTES = 20 * 1024 * 1024
MAX_STRINGS = 5000

SUSPICIOUS_KEYWORDS = [
    "powershell",
    "cmd.exe",
    "subprocess",
    "socket",
    "base64",
    "b64decode",
    "rundll32",
    "regsvr32",
    "virtualalloc",
    "createremotethread"
]


def calculate_sha256(data):
    return hashlib.sha256(data).hexdigest()


def extract_ascii(data):
    pattern = rb"[\x20-\x7e]{" + str(MIN_LENGTH).encode() + rb",}"

    return [
        item.decode("ascii", errors="ignore")
        for item in re.findall(pattern, data)
    ]


def extract_utf16le(data):
    pattern = (
        rb"(?:[\x20-\x7e]\x00){"
        + str(MIN_LENGTH).encode()
        + rb",}"
    )

    results = []

    for item in re.findall(pattern, data):
        try:
            results.append(item.decode("utf-16le"))
        except UnicodeDecodeError:
            continue

    return results


def identify_indicators(strings):
    findings = []

    for value in strings:
        lowered = value.lower()

        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword in lowered:
                findings.append({
                    "type": "SUSPICIOUS_KEYWORD",
                    "value": keyword,
                    "source_string": value
                })

    return findings


def extract_network_indicators(strings):
    indicators = {
        "ipv4_addresses": set(),
        "urls": set()
    }

    ip_pattern = (
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    )

    url_pattern = r"https?://[^\s\"'<>]+"

    for value in strings:
        for match in re.findall(ip_pattern, value):
            parts = match.split(".")

            if all(0 <= int(part) <= 255 for part in parts):
                indicators["ipv4_addresses"].add(match)

        for match in re.findall(url_pattern, value):
            indicators["urls"].add(match)

    return {
        "ipv4_addresses": sorted(indicators["ipv4_addresses"]),
        "urls": sorted(indicators["urls"])
    }


def main():

    if len(sys.argv) != 2:
        print(
            "Usage: python core/string_extractor.py <EVIDENCE_ID>"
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

        if not stored_name or Path(stored_name).name != stored_name:
            raise ValueError("Invalid evidence filename.")

        evidence_path = EVIDENCE_DIR / stored_name

        if not evidence_path.is_file():
            raise FileNotFoundError("Evidence file not found.")

        with open(evidence_path, "rb") as file:
            data = file.read(MAX_BYTES + 1)

        truncated = len(data) > MAX_BYTES

        if truncated:
            data = data[:MAX_BYTES]

        sha256 = calculate_sha256(data)

        ascii_strings = extract_ascii(data)
        utf16_strings = extract_utf16le(data)

        all_strings = list(dict.fromkeys(
            ascii_strings + utf16_strings
        ))

        total_extracted = len(all_strings)
        limited_strings = all_strings[:MAX_STRINGS]

        findings = identify_indicators(limited_strings)

        network_indicators = extract_network_indicators(
            limited_strings
        )

        report = {
            "platform": "UNKNOWN-X",
            "analysis_type": "STATIC_STRING_EXTRACTION",
            "evidence_id": evidence_id,
            "filename": stored_name,
            "analysis_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "sha256_scanned_data": sha256,
            "bytes_scanned": len(data),
            "scan_truncated": truncated,
            "total_strings_extracted": total_extracted,
            "strings_in_report": len(limited_strings),
            "strings": limited_strings,
            "suspicious_keyword_findings": findings,
            "network_indicators": network_indicators,
            "limitations": [
                "Static string extraction only.",
                "Strings do not prove malicious activity.",
                "Binary and encrypted content may not be readable.",
                "Only the first 20 MB is examined.",
                "No evidence file is executed."
            ]
        }

        REPORTS.mkdir(parents=True, exist_ok=True)

        report_path = REPORTS / (
            f"{evidence_id}_string_report.json"
        )

        with open(report_path, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        report_hash = hashlib.sha256(
            report_path.read_bytes()
        ).hexdigest()

        checksum_path = Path(str(report_path) + ".sha256")

        checksum_path.write_text(
            report_hash + "  " + report_path.name + "\n",
            encoding="utf-8"
        )

        print("\nUNKNOWN-X STATIC STRING EXTRACTION")
        print("----------------------------------")
        print("Evidence ID:", evidence_id)
        print("Filename:", stored_name)
        print("Bytes Scanned:", len(data))
        print("Total Strings:", total_extracted)
        print("Suspicious Indicators:", len(findings))
        print(
            "IPv4 Addresses:",
            len(network_indicators["ipv4_addresses"])
        )
        print(
            "URLs:",
            len(network_indicators["urls"])
        )
        print("Truncated:", truncated)

        print("\nExtracted Strings:")

        for value in limited_strings[:20]:
            print(" -", value)

        print("\nReport:", report_path)
        print("\nSTRING EXTRACTION COMPLETED")

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        json.JSONDecodeError
    ) as error:

        print("String extraction failed:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
