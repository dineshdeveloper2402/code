import json
import hashlib
import sys

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent

EVIDENCE_DIR = BASE_DIR / "evidence"
REPORT_DIR = BASE_DIR / "reports"
REGISTRY = EVIDENCE_DIR / "registry.json"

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
    "correlation_report",
    "reliability_report"
]


def load_json(path):
    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError):
        return None


def calculate_sha256(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:

        while True:

            chunk = file.read(1024 * 1024)

            if not chunk:
                break

            digest.update(chunk)

    return digest.hexdigest()


def find_evidence(evidence_id):

    registry = load_json(REGISTRY)

    if not isinstance(registry, dict):
        raise ValueError("Invalid evidence registry")

    records = registry.get("evidence", [])

    for record in records:

        if record.get("evidence_id") == evidence_id:
            return record

    return None


def collect_evidence_hashes(data, location="root"):

    results = []

    hash_keys = {
        "sha256",
        "sha256_scanned_data",
        "scanned_data_sha256",
        "expected_sha256",
        "current_sha256"
    }

    def walk(obj, path):

        if isinstance(obj, dict):

            for key, value in obj.items():

                if key.lower() in {"indicators", "hashes"}:
                    continue

                current_path = f"{path}.{key}"

                if (
                    key.lower() in hash_keys
                    and isinstance(value, str)
                    and len(value) == 64
                ):

                    results.append({
                        "field": current_path,
                        "sha256": value.lower()
                    })

                else:
                    walk(value, current_path)

        elif isinstance(obj, list):

            for index, item in enumerate(obj):
                walk(item, f"{path}[{index}]")

    walk(data, location)

    return results


def verify(evidence_id):

    print("\nUNKNOWN-X EVIDENCE CROSS-VERIFICATION")
    print("-------------------------------------")

    record = find_evidence(evidence_id)

    if record is None:
        print("ERROR: Evidence ID not found")
        return

    stored_name = record.get("stored_filename", "")

    if not stored_name or Path(stored_name).name != stored_name:
        print("ERROR: Invalid evidence filename")
        return

    evidence_path = EVIDENCE_DIR / stored_name

    if not evidence_path.is_file():
        print("ERROR: Evidence file missing")
        return

    expected_hash = record.get("sha256", "").lower()

    actual_hash = calculate_sha256(evidence_path)

    registry_verified = (
        len(expected_hash) == 64
        and actual_hash == expected_hash
    )

    print("Evidence ID:", evidence_id)

    print("Registry SHA-256:", expected_hash)

    print("Actual SHA-256:", actual_hash)

    print(
        "Registry Verification:",
        "PASS" if registry_verified else "FAILED"
    )

    report_results = []

    mismatches = []
    invalid_reports = []
    missing_reports = []
    verified_reports = []

    for name in REPORTS:

        path = REPORT_DIR / f"{evidence_id}_{name}.json"

        if not path.exists():

            missing_reports.append(name)
            continue

        data = load_json(path)

        if not isinstance(data, dict):

            invalid_reports.append(name)
            continue

        report_id = (
            data.get("evidence_id")
            or data.get("investigation_id")
        )

        if report_id and report_id != evidence_id:

            mismatches.append(name)
            continue

        hashes = collect_evidence_hashes(data)

        report_hash_results = []

        for item in hashes:

            value = item["sha256"]
            field = item["field"]

            # Scanned-data hashes represent the full file
            # only when the scan was not truncated.

            if field.endswith(
                ("sha256_scanned_data", "scanned_data_sha256")
            ) and data.get("scan_truncated") is True:

                report_hash_results.append({
                    "field": field,
                    "status": "SKIPPED_TRUNCATED_SCAN"
                })

                continue

            status = (
                "MATCH"
                if value == actual_hash
                else "MISMATCH"
            )

            report_hash_results.append({
                "field": field,
                "status": status
            })

            if status == "MISMATCH":
                mismatches.append(
                    f"{name}:{field}"
                )

        report_results.append({
            "report": name,
            "evidence_id_verified": True,
            "hash_checks": report_hash_results
        })

        verified_reports.append(name)

    all_hashes_match = len(mismatches) == 0

    overall_status = (
        "VERIFICATION_PASSED"
        if registry_verified
        and all_hashes_match
        and not invalid_reports
        and not mismatches
        else "VERIFICATION_REQUIRES_REVIEW"
    )

    result = {

        "platform": "UNKNOWN-X",

        "analysis_type": "EVIDENCE_CROSS_VERIFICATION",

        "evidence_id": evidence_id,

        "verification_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "evidence_information": {

            "stored_filename": stored_name,

            "expected_sha256": expected_hash,

            "actual_sha256": actual_hash,

            "registry_integrity_verified": registry_verified
        },

        "report_verification": {

            "reports_expected": len(REPORTS),

            "reports_verified": len(verified_reports),

            "missing_reports": missing_reports,

            "invalid_reports": invalid_reports,

            "evidence_id_mismatches": [
                name for name in mismatches
                if ":" not in name
            ],

            "hash_mismatches": [
                name for name in mismatches
                if ":" in name
            ],

            "details": report_results
        },

        "hash_consistency": all_hashes_match,

        "overall_status": overall_status,

        "limitations": [

            "SHA-256 matching does not prove original authenticity.",

            "Local registry and reports may be modified.",

            "Truncated scan hashes cannot verify the entire file.",

            "Missing reports reduce verification completeness.",

            "This module does not execute evidence files."

        ]
    }

    output = (
        REPORT_DIR /
        f"{evidence_id}_cross_verification_report.json"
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

    print("\nReport Verification")

    print("Reports Verified:", len(verified_reports))

    print("Missing Reports:", len(missing_reports))

    print("Invalid Reports:", len(invalid_reports))

    print("Hash Mismatches:", len([
        item for item in mismatches if ":" in item
    ]))

    print("Hash Consistency:", all_hashes_match)

    print("Overall Status:", overall_status)

    print("Report:", output)

    print("\nCROSS-VERIFICATION COMPLETED")


if __name__ == "__main__":

    if len(sys.argv) != 2:

        print(
            "Usage: python core/evidence_cross_verifier.py <EVIDENCE_ID>"
        )

        sys.exit(1)

    verify(sys.argv[1])
