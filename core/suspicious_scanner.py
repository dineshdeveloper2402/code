import json
import hashlib
import sys
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORTS = BASE_DIR / "reports"

SUSPICIOUS_INDICATORS = {
    "script_execution": [
        b"powershell",
        b"cmd.exe",
        b"/bin/bash",
        b"subprocess",
        b"os.system"
    ],
    "network_activity": [
        b"socket",
        b"requests.get",
        b"urllib",
        b"http://",
        b"https://"
    ],
    "encoded_content": [
        b"base64",
        b"fromhex",
        b"b64decode"
    ],
    "suspicious_commands": [
        b"whoami",
        b"systeminfo",
        b"ipconfig",
        b"net user"
    ]
}


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def scan_file(file_path):
    findings = []
    content = file_path.read_bytes().lower()

    for category, indicators in SUSPICIOUS_INDICATORS.items():
        for indicator in indicators:
            if indicator.lower() in content:
                findings.append({
                    "category": category,
                    "indicator": indicator.decode("utf-8"),
                    "severity": "LOW"
                })

    return findings


def main():
    if len(sys.argv) != 2:
        print("Usage: python core/suspicious_scanner.py <EVIDENCE_ID>")
        sys.exit(1)

    evidence_id = sys.argv[1]

    try:
        with open(REGISTRY, "r", encoding="utf-8") as file:
            registry = json.load(file)

        if not isinstance(registry, dict):
            raise ValueError("Invalid registry structure.")

        records = registry.get("evidence", [])

        if not isinstance(records, list):
            raise ValueError("Invalid evidence registry format.")

        record = next(
            (
                item for item in records
                if isinstance(item, dict)
                and item.get("evidence_id") == evidence_id
            ),
            None
        )

        if record is None:
            print("Evidence ID not found.")
            sys.exit(1)

        stored_name = record.get("stored_filename", "")

        if not stored_name or Path(stored_name).name != stored_name:
            raise ValueError("Invalid evidence filename.")

        evidence_path = EVIDENCE_DIR / stored_name

        if not evidence_path.is_file():
            raise FileNotFoundError("Evidence file not found.")

        findings = scan_file(evidence_path)
        sha256 = calculate_sha256(evidence_path)

        report = {
            "evidence_id": evidence_id,
            "filename": stored_name,
            "sha256": sha256,
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "findings_count": len(findings),
            "findings": findings,
            "assessment": (
                "INDICATORS_FOUND"
                if findings
                else "NO_KNOWN_INDICATORS_FOUND"
            ),
            "limitations": [
                "Static string matching only.",
                "Indicators do not prove malware infection.",
                "No file execution performed.",
                "This scanner cannot detect all malware."
            ]
        }

        REPORTS.mkdir(parents=True, exist_ok=True)

        report_path = REPORTS / (
            f"{evidence_id}_suspicious_report.json"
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

        print("\nUNKNOWN-X SUSPICIOUS INDICATOR SCAN")
        print("-----------------------------------")
        print("Evidence ID:", evidence_id)
        print("Filename:", stored_name)
        print("SHA-256:", sha256)
        print("Findings:", len(findings))
        print("Assessment:", report["assessment"])

        for finding in findings:
            print(
                finding["category"],
                "->",
                finding["indicator"]
            )

        print("Report:", report_path)
        print("\nSCAN COMPLETED")

    except (OSError, ValueError, KeyError, TypeError,
            json.JSONDecodeError) as error:
        print("Scan failed:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
