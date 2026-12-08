import json
import hashlib
import sys
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORTS = BASE_DIR / "reports"


def load_json(path):
    if not path.is_file():
        return None

    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def calculate_sha256(path):
    sha256 = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def load_analysis_report(evidence_id, suffix):
    path = REPORTS / f"{evidence_id}_{suffix}.json"
    return load_json(path)


def main():

    if len(sys.argv) != 2:
        print(
            "Usage: python core/investigation_summary.py <EVIDENCE_ID>"
        )
        sys.exit(1)

    evidence_id = sys.argv[1]

    try:
        registry = load_json(REGISTRY)

        if not isinstance(registry, dict):
            raise ValueError("Invalid evidence registry.")

        records = registry.get("evidence", [])

        if not isinstance(records, list):
            raise ValueError("Invalid evidence records.")

        evidence = next(
            (
                item for item in records
                if isinstance(item, dict)
                and item.get("evidence_id") == evidence_id
            ),
            None
        )

        if evidence is None:
            raise ValueError("Evidence ID not found.")

        stored_name = evidence.get("stored_filename", "")

        if not stored_name or Path(stored_name).name != stored_name:
            raise ValueError("Invalid evidence filename.")

        evidence_path = EVIDENCE_DIR / stored_name

        if not evidence_path.is_file():
            raise FileNotFoundError("Evidence file missing.")

        # Integrity verification
        expected_hash = evidence.get("sha256")
        current_hash = calculate_sha256(evidence_path)

        integrity_verified = (
            isinstance(expected_hash, str)
            and current_hash == expected_hash
        )

        # Load analysis reports
        metadata = load_analysis_report(
            evidence_id, "metadata_report"
        )

        file_type = load_analysis_report(
            evidence_id, "file_type_report"
        )

        suspicious = load_analysis_report(
            evidence_id, "suspicious_report"
        )

        timeline = load_analysis_report(
            evidence_id, "forensic_timeline"
        )

        # Chain of custody
        custody = evidence.get("custody_history", [])

        if not isinstance(custody, list):
            custody = []

        # Investigation assessment
        findings_count = 0

        if isinstance(suspicious, dict):
            findings_count = suspicious.get("findings_count", 0)

            if not isinstance(findings_count, int):
                findings_count = 0

        if not integrity_verified:
            assessment = "INTEGRITY_CHECK_FAILED"

        elif findings_count > 0:
            assessment = "SUSPICIOUS_INDICATORS_FOUND"

        else:
            assessment = "NO_KNOWN_INDICATORS_FOUND"

        # Build summary
        summary = {
            "investigation_id": evidence_id,
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "platform": "UNKNOWN-X",

            "evidence_information": {
                "evidence_id": evidence_id,
                "original_filename": evidence.get(
                    "original_filename"
                ),
                "stored_filename": stored_name,
                "file_extension": evidence.get(
                    "file_extension"
                ),
                "file_size_bytes": evidence.get(
                    "file_size_bytes"
                ),
                "collection_timestamp": evidence.get(
                    "collection_timestamp"
                )
            },

            "integrity_analysis": {
                "expected_sha256": expected_hash,
                "current_sha256": current_hash,
                "integrity_verified": integrity_verified
            },

            "metadata_analysis": metadata,

            "file_type_analysis": file_type,

            "suspicious_indicator_analysis": suspicious,

            "chain_of_custody": custody,

            "forensic_timeline": timeline,

            "investigation_assessment": assessment,

            "analysis_completeness": {
                "metadata_report_available": metadata is not None,
                "file_type_report_available": file_type is not None,
                "suspicious_report_available": suspicious is not None,
                "timeline_report_available": timeline is not None
            },

            "limitations": [
                "Static analysis does not prove malware infection.",
                "Zero indicators do not guarantee a file is safe.",
                "SHA-256 comparison checks integrity against the registry value.",
                "The local registry and reports are not tamper-proof.",
                "This summary is an investigative aid, not a legal conclusion."
            ]
        }

        REPORTS.mkdir(parents=True, exist_ok=True)

        report_path = REPORTS / (
            f"{evidence_id}_investigation_summary.json"
        )

        with open(report_path, "w", encoding="utf-8") as file:
            json.dump(summary, file, indent=4)

        report_hash = calculate_sha256(report_path)

        checksum_path = Path(str(report_path) + ".sha256")

        checksum_path.write_text(
            report_hash + "  " + report_path.name + "\n",
            encoding="utf-8"
        )

        print("\nUNKNOWN-X UNIFIED INVESTIGATION SUMMARY")
        print("---------------------------------------")

        print("Investigation ID:", evidence_id)
        print("Evidence:", stored_name)
        print("Integrity:", "VERIFIED" if integrity_verified else "FAILED")
        print("Suspicious Findings:", findings_count)
        print("Custody Events:", len(custody))

        print("\nInvestigation Assessment:", assessment)

        print("\nAnalysis Reports:")
        for name, available in summary["analysis_completeness"].items():
            print(name, ":", "AVAILABLE" if available else "MISSING")

        print("\nReport:", report_path)
        print("\nINVESTIGATION SUMMARY GENERATED")

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        json.JSONDecodeError
    ) as error:

        print("Investigation summary failed:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
