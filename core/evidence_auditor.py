import hashlib
import json
import argparse

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = BASE_DIR / "evidence"
REGISTRY = EVIDENCE_DIR / "registry.json"


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def load_registry():
    if not REGISTRY.exists():
        raise FileNotFoundError("Evidence registry not found.")

    with open(REGISTRY, "r") as file:
        return json.load(file)


def list_evidence():

    registry = load_registry()

    print("\nUNKNOWN-X EVIDENCE REGISTRY")
    print("----------------------------")

    records = registry.get("evidence", [])

    if not records:
        print("No evidence records found.")
        return

    for record in records:
        print("\nEvidence ID:", record["evidence_id"])
        print("File:", record["original_filename"])
        print("Status:", record["collection_status"])


def verify_evidence(evidence_id):

    registry = load_registry()

    record = next(
        (
            item for item in registry.get("evidence", [])
            if item.get("evidence_id") == evidence_id
        ),
        None
    )

    if record is None:
        print("ERROR: Evidence ID not found.")
        return

    stored_name = record.get("stored_filename", "")

    if not stored_name or Path(stored_name).name != stored_name:
        print("ERROR: Invalid evidence filename.")
        return

    evidence_path = EVIDENCE_DIR / stored_name

    if not evidence_path.is_file():
        print("RESULT: EVIDENCE FILE MISSING")
        return

    expected_hash = record.get("sha256", "")
    actual_hash = calculate_sha256(evidence_path)

    print("\nUNKNOWN-X EVIDENCE AUDIT")
    print("-------------------------")
    print("Evidence ID:", evidence_id)
    print("File:", stored_name)
    print("Expected SHA-256:", expected_hash)
    print("Current SHA-256:", actual_hash)

    if expected_hash == actual_hash:
        print("\nRESULT: INTEGRITY VERIFIED")
    else:
        print("\nRESULT: INTEGRITY COMPROMISED")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="UNKNOWN-X Evidence Integrity Auditor"
    )

    parser.add_argument(
        "action",
        choices=["list", "verify"]
    )

    parser.add_argument(
        "evidence_id",
        nargs="?"
    )

    args = parser.parse_args()

    try:

        if args.action == "list":
            list_evidence()

        elif args.action == "verify":

            if not args.evidence_id:
                parser.error("Evidence ID is required for verification.")

            verify_evidence(args.evidence_id)

    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("Audit failed:", error)
