import json
import hashlib
import sys
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

REPORT_TYPES = {
    "file_type": "file_type_report",
    "metadata": "metadata_report",
    "suspicious": "suspicious_report",
    "timeline": "forensic_timeline",
    "strings": "string_report",
    "ioc": "ioc_report",
    "entropy": "entropy_report",
    "pe": "pe_report",
    "yara": "yara_report",
    "risk": "risk_report",
    "summary": "investigation_summary",
    "forensic": "forensic_report"
}


def load_report(path):
    try:
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if isinstance(data, dict):
            return data

    except (OSError, json.JSONDecodeError):
        return None

    return None


def find_values(data, target_keys):
    found = []

    def walk(obj):
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key.lower() in target_keys:
                    found.append(value)
                walk(value)

        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(data)
    return found


def correlate(evidence_id):
    reports = {}
    missing = []
    mismatched = []

    for name, suffix in REPORT_TYPES.items():
        path = REPORT_DIR / f"{evidence_id}_{suffix}.json"

        if not path.exists():
            missing.append(name)
            continue

        data = load_report(path)

        if data is None:
            mismatched.append({
                "report": name,
                "issue": "INVALID_OR_UNREADABLE_JSON"
            })
            continue

        report_id = data.get("evidence_id")

        if report_id and report_id != evidence_id:
            mismatched.append({
                "report": name,
                "issue": "EVIDENCE_ID_MISMATCH"
            })
            continue

        reports[name] = data

    hashes = {}

    for name, data in reports.items():
        values = find_values(data, {"sha256"})

        for value in values:
            if isinstance(value, str) and len(value) == 64:
                hashes.setdefault(value.lower(), []).append(name)

    hash_consistent = len(hashes) <= 1

    file_type = reports.get("file_type", {})
    suspicious = reports.get("suspicious", {})
    ioc = reports.get("ioc", {})
    entropy = reports.get("entropy", {})
    yara = reports.get("yara", {})
    pe = reports.get("pe", {})
    timeline = reports.get("timeline", {})

    suspicious_findings = find_values(
        suspicious, {"findings", "indicators"}
    )

    ioc_values = find_values(
        ioc, {"iocs", "indicators", "results"}
    )

    yara_matches = find_values(
        yara, {"matches", "rules_matched"}
    )

    timeline_events = find_values(
        timeline, {"events", "timeline"}
    )

    def count_items(values):
        total = 0
        for value in values:
            if isinstance(value, list):
                total += len(value)
            elif isinstance(value, dict):
                total += len(value)
            elif isinstance(value, int):
                total += value
        return total

    correlation = {
        "platform": "UNKNOWN-X",
        "analysis_type": "REPORT_CORRELATION",
        "evidence_id": evidence_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),

        "reports_found": list(reports.keys()),
        "missing_reports": missing,
        "report_errors": mismatched,

        "hash_analysis": {
            "unique_sha256_values": len(hashes),
            "hash_consistent": hash_consistent,
            "hash_sources": hashes
        },

        "analysis_overview": {
            "file_type": file_type.get("detected_file_type"),
            "detection_status": file_type.get("detection_status"),
            "registry_integrity": file_type.get(
                "registry_integrity_verified"
            ),
            "suspicious_report_available": "suspicious" in reports,
            "ioc_report_available": "ioc" in reports,
            "entropy_report_available": "entropy" in reports,
            "yara_report_available": "yara" in reports,
            "pe_report_available": "pe" in reports
        },

        "event_counts": {
            "suspicious_findings": count_items(suspicious_findings),
            "ioc_items": count_items(ioc_values),
            "yara_matches": count_items(yara_matches),
            "timeline_events": count_items(timeline_events)
        },

        "pe_analysis_available": "pe" in reports,

        "correlation_status": (
            "HASH_INCONSISTENCY_DETECTED"
            if not hash_consistent
            else "CORRELATION_COMPLETED"
        ),

        "limitations": [
            "Correlation depends on available analysis reports.",
            "Missing reports may reduce correlation completeness.",
            "Matching hashes do not independently prove authenticity.",
            "Static analysis findings require manual review.",
            "This report is an investigative aid, not a legal conclusion."
        ]
    }

    output = REPORT_DIR / f"{evidence_id}_correlation_report.json"

    with output.open("w", encoding="utf-8") as file:
        json.dump(correlation, file, indent=4)

    report_hash = hashlib.sha256(
        output.read_bytes()
    ).hexdigest()

    checksum_path = Path(str(output) + ".sha256")

    checksum_path.write_text(
        report_hash + "  " + output.name + "\n",
        encoding="utf-8"
    )

    print("\nUNKNOWN-X REPORT CORRELATION ENGINE")
    print("-----------------------------------")
    print("Evidence ID:", evidence_id)
    print("Reports Found:", len(reports))
    print("Missing Reports:", len(missing))
    print("Hash Consistent:", hash_consistent)
    print("Correlation:", correlation["correlation_status"])
    print("Report:", output)
    print("\nREPORT CORRELATION COMPLETED")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python core/report_correlator.py <EVIDENCE_ID>")
        sys.exit(1)

    correlate(sys.argv[1])
