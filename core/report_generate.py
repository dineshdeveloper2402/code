import hashlib
import json
import uuid

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent

EVIDENCE_DIR = BASE_DIR / "evidence"
REGISTRY = EVIDENCE_DIR / "registry.json"

REPORT_DIR = BASE_DIR / "reports"
AUDIT_LOG = BASE_DIR / "logs" / "security_audit.json"


def calculate_sha256(path):

    sha256 = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def load_json(path):

    if not path.is_file():
        return None

    with open(path, "r") as file:
        return json.load(file)


def generate_report(evidence_id):

    registry = load_json(REGISTRY)

    if registry is None:
        raise FileNotFoundError("Evidence registry not found.")

    record = next(
        (
            item for item in registry.get("evidence", [])
            if item.get("evidence_id") == evidence_id
        ),
        None
    )

    if record is None:
        raise ValueError("Evidence ID not found.")

    stored_name = record.get("stored_filename", "")

    if not stored_name or Path(stored_name).name != stored_name:
        raise ValueError("Invalid evidence filename.")

    evidence_path = EVIDENCE_DIR / stored_name

    expected_hash = record.get("sha256", "")

    if evidence_path.is_file():

        actual_hash = calculate_sha256(evidence_path)

        if expected_hash == actual_hash:
            integrity = "VERIFIED"
        else:
            integrity = "MODIFIED"

    else:

        actual_hash = None
        integrity = "MISSING"

    audit_logs = load_json(AUDIT_LOG) or []

    report = {

        "report_id": str(uuid.uuid4()),

        "platform": "UNKNOWN-X",

        "report_type": "DIGITAL_FORENSIC_EVIDENCE_REPORT",

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "evidence": {

            "evidence_id": evidence_id,

            "original_filename": record.get(
                "original_filename"
            ),

            "stored_filename": stored_name,

            "file_size_bytes": record.get(
                "file_size_bytes"
            ),

            "collection_timestamp": record.get(
                "collection_timestamp"
            ),

            "collection_status": record.get(
                "collection_status"
            ),

            "expected_sha256": expected_hash,

            "current_sha256": actual_hash,

            "integrity_status": integrity

        },

        "chain_of_custody": record.get(
            "custody_history", []
        ),

        "audit_information": audit_logs,

        "limitations": [
            "Prototype forensic report.",
            "Local JSON registry is not tamper-proof.",
            "Report does not establish legal admissibility.",
            "Timestamps are system-generated and not independently trusted."
        ]

    }

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    output = REPORT_DIR / (
        evidence_id + "_forensic_report.json"
    )

    output.write_text(
        json.dumps(report, indent=4)
    )

    report_hash = calculate_sha256(output)

    checksum_file = output.with_suffix(
        ".json.sha256"
    )

    checksum_file.write_text(
        report_hash + "  " + output.name + "\n"
    )

    print("\nUNKNOWN-X FORENSIC REPORT")
    print("--------------------------")

    print("Report ID:", report["report_id"])
    print("Evidence ID:", evidence_id)
    print("Integrity:", integrity)

    print("Report:", output)
    print("SHA-256:", report_hash)

    print("\nREPORT GENERATION SUCCESSFUL")


if __name__ == "__main__":

    import argparse

    parser = argparse.ArgumentParser()

    parser.add_argument("evidence_id")

    args = parser.parse_args()

    try:

        generate_report(args.evidence_id)

    except (
        OSError,
        ValueError,
        KeyError,
        json.JSONDecodeError
    ) as error:

        print("Report generation failed:", error)

