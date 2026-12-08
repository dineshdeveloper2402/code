import hashlib
import json
import shutil
import uuid

from pathlib import Path
from datetime import datetime, timezone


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
    if REGISTRY.exists():
        return json.loads(REGISTRY.read_text())

    return {"evidence": []}


def save_registry(data):
    temp = REGISTRY.with_suffix(".tmp")

    temp.write_text(json.dumps(data, indent=4))
    temp.replace(REGISTRY)


def collect_evidence(file_path):

    source = Path(file_path).expanduser().resolve(strict=True)

    if not source.is_file():
        raise ValueError("Source must be a regular file.")

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    evidence_id = str(uuid.uuid4())
    collected_at = datetime.now(timezone.utc).isoformat()

    original_hash = calculate_sha256(source)

    destination = EVIDENCE_DIR / (
        evidence_id + "__" + source.name
    )

    shutil.copy2(source, destination)

    collected_hash = calculate_sha256(destination)

    if original_hash != collected_hash:
        raise ValueError("Evidence copy integrity check failed.")

    stat = source.stat()

    record = {
        "evidence_id": evidence_id,
        "original_filename": source.name,
        "stored_filename": destination.name,
        "file_extension": source.suffix.lower(),
        "file_size_bytes": stat.st_size,
        "sha256": collected_hash,
        "collection_timestamp": collected_at,
        "collection_status": "SUCCESS",
        "custody_history": [
            {
                "event": "EVIDENCE_COLLECTED",
                "timestamp": collected_at,
                "details": "File copied and SHA-256 verified."
            }
        ]
    }

    registry = load_registry()
    registry["evidence"].append(record)

    save_registry(registry)

    print("\nUNKNOWN-X EVIDENCE COLLECTION")
    print("--------------------------------")
    print("Evidence ID:", evidence_id)
    print("File:", source.name)
    print("Size:", stat.st_size, "bytes")
    print("SHA-256:", collected_hash)
    print("Status: SUCCESS")
    print("Integrity: VERIFIED")
    print("Stored at:", destination)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="UNKNOWN-X Evidence Collector"
    )

    parser.add_argument("file", help="File to collect")

    args = parser.parse_args()

    try:
        collect_evidence(args.file)

    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("Collection failed:", error)
