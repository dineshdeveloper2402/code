import json
import sys
import hashlib

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"
EVIDENCE_DIR = BASE_DIR / "evidence"
REGISTRY = EVIDENCE_DIR / "registry.json"


REPORTS = {
    "metadata": "metadata_report",
    "file_signature": "file_type_report",
    "suspicious_analysis": "suspicious_report",
    "timeline": "forensic_timeline",
    "string_analysis": "string_report",
    "ioc_analysis": "ioc_report",
    "entropy_analysis": "entropy_report",
    "pe_analysis": "pe_report",
    "yara_analysis": "yara_report",
    "risk_assessment": "risk_report",
    "investigation_summary": "investigation_summary",
    "forensic_report": "forensic_report",
    "report_correlation": "correlation_report",
    "reliability": "reliability_report",
    "cross_verification": "cross_verification_report"
}


def load_json(path):

    try:

        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if isinstance(data, dict):
            return data

    except (OSError, json.JSONDecodeError):
        return None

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
        return None

    for record in registry.get("evidence", []):

        if record.get("evidence_id") == evidence_id:
            return record

    return None


def generate(evidence_id):

    print("\nUNKNOWN-X MASTER INVESTIGATION REPORT")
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

    actual_hash = calculate_sha256(evidence_path)

    expected_hash = record.get("sha256", "").lower()

    integrity_verified = (
        len(expected_hash) == 64
        and actual_hash == expected_hash
    )

    collected_reports = {}
    missing_reports = []
    invalid_reports = []
    mismatched_reports = []

    for name, suffix in REPORTS.items():

        path = REPORT_DIR / f"{evidence_id}_{suffix}.json"

        if not path.exists():

            missing_reports.append(name)
            continue

        data = load_json(path)

        if data is None:

            invalid_reports.append(name)
            continue

        report_id = (
            data.get("evidence_id")
            or data.get("investigation_id")
        )

        if report_id and report_id != evidence_id:

            mismatched_reports.append(name)
            continue

        collected_reports[name] = data

    report_completeness = {

        "expected_reports": len(REPORTS),

        "collected_reports": len(collected_reports),

        "missing_reports": missing_reports,

        "invalid_reports": invalid_reports,

        "mismatched_reports": mismatched_reports,

        "complete": (
            len(collected_reports) == len(REPORTS)
        )
    }

    master = {

        "platform": "UNKNOWN-X",

        "analysis_type": "MASTER_INVESTIGATION_REPORT",

        "master_report_id": evidence_id,

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "case_information": {

            "evidence_id": evidence_id,

            "original_filename": record.get(
                "original_filename"
            ),

            "stored_filename": stored_name,

            "file_extension": record.get(
                "file_extension"
            ),

            "file_size_bytes": record.get(
                "file_size_bytes"
            ),

            "collection_timestamp": record.get(
                "collection_timestamp"
            )
        },

        "evidence_integrity": {

            "expected_sha256": expected_hash,

            "actual_sha256": actual_hash,

            "integrity_verified": integrity_verified
        },

        "report_completeness": report_completeness,

        "investigation_reports": collected_reports,

        "overall_assessment": {

            "evidence_integrity": (
                "VERIFIED"
                if integrity_verified
                else "FAILED"
            ),

            "report_collection": (
                "COMPLETE"
                if report_completeness["complete"]
                else "INCOMPLETE"
            ),

            "cross_verification": collected_reports.get(
                "cross_verification", {}
            ).get("overall_status", "NOT_AVAILABLE"),

            "reliability_level": collected_reports.get(
                "reliability", {}
            ).get("reliability_level", "NOT_AVAILABLE"),

            "risk_level": collected_reports.get(
                "risk_assessment", {}
            ).get("risk_level", "NOT_AVAILABLE")
        },

        "limitations": [

            "This report consolidates existing analysis reports.",

            "Original reports are not modified.",

            "Static analysis does not prove malware infection.",

            "SHA-256 matching does not prove original authenticity.",

            "Local reports and registry are not tamper-proof.",

            "Automated findings require manual forensic review.",

            "This report is not a legal conclusion."
        ]
    }

    output = (
        REPORT_DIR /
        f"{evidence_id}_master_investigation_report.json"
    )

    with output.open("w", encoding="utf-8") as file:

        json.dump(master, file, indent=4)

    report_hash = calculate_sha256(output)

    checksum_path = Path(str(output) + ".sha256")

    with checksum_path.open("w", encoding="utf-8") as file:

        file.write(report_hash + "\n")

    print("Evidence ID:", evidence_id)

    print("Evidence Integrity:", integrity_verified)

    print(
        "Reports Collected:",
        len(collected_reports),
        "/",
        len(REPORTS)
    )

    print(
        "Missing Reports:",
        len(missing_reports)
    )

    print(
        "Invalid Reports:",
        len(invalid_reports)
    )

    print(
        "Report Collection:",
        "COMPLETE" if report_completeness["complete"]
        else "INCOMPLETE"
    )

    print("Master SHA-256:", report_hash)

    print("Master Report:", output)

    print("Checksum:", checksum_path)

    print("\nMASTER INVESTIGATION REPORT GENERATED")


if __name__ == "__main__":

    if len(sys.argv) != 2:

        print(
            "Usage: python core/master_report_generator.py <EVIDENCE_ID>"
        )

        sys.exit(1)

    generate(sys.argv[1])
