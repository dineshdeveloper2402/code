import json
import hashlib
import sys
from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

REPORTS = [
    "file_type_report",
    "metadata_report",
    "suspicious_report",
    "forensic_timeline",
    "string_report",
    "ioc_report",
    "entropy_report",
    "pe_report",
    "yara_report",
    "risk_report",
    "investigation_summary",
    "forensic_report",
    "correlation_report"
]


def load_json(path):
    try:
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if isinstance(data, dict):
            return data

    except (OSError, json.JSONDecodeError):
        return None

    return None


def inspect(evidence_id):

    issues = []
    loaded = {}
    missing = []
    invalid = []
    mismatched = []

    now = datetime.now(timezone.utc)

    # REPORT VALIDATION

    for name in REPORTS:

        path = REPORT_DIR / f"{evidence_id}_{name}.json"

        if not path.exists():
            missing.append(name)
            continue

        data = load_json(path)

        if data is None:
            invalid.append(name)
            continue

        report_id = data.get("evidence_id")

        if report_id and report_id != evidence_id:
            mismatched.append(name)
            continue

        loaded[name] = data

        timestamp = (
            data.get("analysis_timestamp")
            or data.get("generated_at")
        )

        if timestamp:
            try:
                report_time = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )

                if report_time.tzinfo is None:
                    report_time = report_time.replace(
                        tzinfo=timezone.utc
                    )

                if report_time > now:
                    issues.append(
                        f"FUTURE_TIMESTAMP:{name}"
                    )

            except ValueError:
                issues.append(
                    f"INVALID_TIMESTAMP:{name}"
                )

    if missing:
        issues.append("MISSING_REPORTS")

    if invalid:
        issues.append("INVALID_JSON_REPORTS")

    if mismatched:
        issues.append("EVIDENCE_ID_MISMATCH")

    # SHA256 CONSISTENCY

    hashes = {}

    for name, data in loaded.items():

        keys = [
            "sha256",
            "sha256_scanned_data",
            "scanned_data_sha256",
            "expected_sha256",
            "current_sha256"
        ]

        for key in keys:

            value = data.get(key)

            if isinstance(value, str) and len(value) == 64:
                hashes.setdefault(
                    value.lower(), []
                ).append(name)

        integrity = data.get("integrity")

        if isinstance(integrity, dict):

            for key in [
                "expected_sha256",
                "current_sha256"
            ]:

                value = integrity.get(key)

                if isinstance(value, str) and len(value) == 64:
                    hashes.setdefault(
                        value.lower(), []
                    ).append(name)

    hash_consistent = len(hashes) <= 1

    if not hash_consistent:
        issues.append("SHA256_INCONSISTENCY")

    # YARA CONSISTENCY

    yara = loaded.get("yara_report", {})

    yara_total = yara.get("total_matches")
    yara_rules = yara.get("matched_rules", [])

    yara_check = "NOT_AVAILABLE"

    if isinstance(yara_total, int) and isinstance(yara_rules, list):

        if yara_total == len(yara_rules):
            yara_check = "PASS"
        else:
            yara_check = "FAILED"
            issues.append("YARA_COUNT_MISMATCH")

    # IOC CONSISTENCY

    ioc = loaded.get("ioc_report", {})

    ioc_counts = ioc.get("ioc_count", {})
    ioc_indicators = ioc.get("indicators", {})

    ioc_check = "NOT_AVAILABLE"

    if isinstance(ioc_counts, dict) and isinstance(ioc_indicators, dict):

        ioc_check = "PASS"

        for key, count in ioc_counts.items():

            if key in ["md5", "sha1", "sha256"]:

                hashes_data = ioc_indicators.get("hashes", {})

                values = hashes_data.get(key, [])

            else:

                values = ioc_indicators.get(key, [])

            if not isinstance(values, list) or not isinstance(count, int):
                ioc_check = "FAILED"
                issues.append(
                    f"IOC_DATA_FORMAT_ERROR:{key}"
                )
                continue

            if count != len(values):

                ioc_check = "FAILED"

                issues.append(
                    f"IOC_COUNT_MISMATCH:{key}"
                )

    # RISK REPORT CONSISTENCY

    risk = loaded.get("risk_report", {})

    if risk:

        if risk.get("integrity_verified") is False:

            issues.append(
                "EVIDENCE_INTEGRITY_FAILED"
            )

    # RELIABILITY SCORE

    score = 100

    score -= len(missing) * 5
    score -= len(invalid) * 10
    score -= len(mismatched) * 15
    score -= len(issues) * 3

    score = max(0, min(100, score))

    if score >= 90:
        level = "HIGH_RELIABILITY"

    elif score >= 70:
        level = "MODERATE_RELIABILITY"

    elif score >= 40:
        level = "LOW_RELIABILITY"

    else:
        level = "UNRELIABLE"

    # FINAL REPORT

    result = {

        "platform": "UNKNOWN-X",

        "analysis_type": "INVESTIGATION_RELIABILITY",

        "evidence_id": evidence_id,

        "generated_at": now.isoformat(),

        "reports_expected": len(REPORTS),

        "reports_loaded": len(loaded),

        "missing_reports": missing,

        "invalid_reports": invalid,

        "evidence_id_mismatches": mismatched,

        "hash_analysis": {

            "unique_sha256_values": len(hashes),

            "hash_consistent": hash_consistent,

            "hash_sources": hashes
        },

        "consistency_checks": {

            "yara_total_matches": yara_total,

            "yara_rule_entries": (
                len(yara_rules)
                if isinstance(yara_rules, list)
                else None
            ),

            "yara_count_check": yara_check,

            "ioc_count_check": ioc_check,

            "issues": issues
        },

        "reliability_score": score,

        "reliability_level": level,

        "limitations": [

            "Reliability score is heuristic, not a probability.",

            "File timestamps can be modified.",

            "Matching hashes do not prove authenticity.",

            "Report presence does not prove analysis correctness.",

            "Local reports are not tamper-proof.",

            "Manual forensic review remains necessary."

        ]
    }

    output = (
        REPORT_DIR /
        f"{evidence_id}_reliability_report.json"
    )

    with output.open("w", encoding="utf-8") as file:

        json.dump(result, file, indent=4)

    report_hash = hashlib.sha256(
        output.read_bytes()
    ).hexdigest()

    checksum_path = Path(str(output) + ".sha256")

    checksum_path.write_text(
        report_hash + "  " + output.name + "\n",
        encoding="utf-8"
    )

    print("\nUNKNOWN-X INVESTIGATION RELIABILITY")

    print("-----------------------------------")

    print("Evidence ID:", evidence_id)

    print(
        "Reports Loaded:",
        len(loaded),
        "/",
        len(REPORTS)
    )

    print("Missing Reports:", len(missing))

    print("Invalid Reports:", len(invalid))

    print("Hash Consistent:", hash_consistent)

    print("YARA Check:", yara_check)

    print("IOC Check:", ioc_check)

    print("Reliability Score:", score, "/ 100")

    print("Reliability Level:", level)

    print("Issues Detected:", len(issues))

    print("Report:", output)

    print("\nRELIABILITY ANALYSIS COMPLETED")


if __name__ == "__main__":

    if len(sys.argv) != 2:

        print(
            "Usage: python core/reliability_engine.py <EVIDENCE_ID>"
        )

        sys.exit(1)

    inspect(sys.argv[1])
