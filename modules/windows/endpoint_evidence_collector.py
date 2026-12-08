import hashlib
import json
import platform
import sys
import uuid

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))


from modules.windows.system_collector import (
    collect_windows_information
)

from modules.windows.process_intelligence import (
    collect_process_information
)

from modules.windows.network_intelligence import (
    collect_network_information
)


EVIDENCE_DIR = BASE_DIR / "evidence"
REPORT_DIR = BASE_DIR / "reports"

def calculate_sha256(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            sha256.update(chunk)

    return sha256.hexdigest()


def collect_endpoint_evidence():

    if platform.system() != "Windows":
        raise RuntimeError(
            "Endpoint evidence collection requires Windows."
        )

    print("\nCollecting System Information...")

    system_data = collect_windows_information()

    print("Collecting Process Information...")

    process_data = collect_process_information()

    print("Collecting Network Information...")

    network_data = collect_network_information()

    evidence_id = str(uuid.uuid4())

    collection_time = datetime.now(
        timezone.utc
    ).isoformat()

    evidence = {
        "platform": "UNKNOWN-X",

        "evidence_id": evidence_id,

        "collection_timestamp": collection_time,

        "collection_type": "WINDOWS_ENDPOINT_METADATA",

        "collection_status": "SUCCESS",

        "endpoint_information": {
            "system": system_data,
            "processes": process_data,
            "network": network_data
        },

        "limitations": [
            "Collection requires an authorized Windows endpoint.",
            "Some process information may be unavailable.",
            "Network information is a point-in-time snapshot.",
            "This collector does not acquire RAM or disk images.",
            "This collector does not collect passwords or credentials."
        ]
    }

    return evidence


def save_evidence(evidence):

    EVIDENCE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    evidence_id = evidence["evidence_id"]

    evidence_path = (
        EVIDENCE_DIR /
        f"windows_endpoint_{evidence_id}.json"
    )

    temporary_path = evidence_path.with_suffix(
        ".json.tmp"
    )

    with open(
        temporary_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            evidence,
            file,
            indent=4,
            ensure_ascii=False
        )

    temporary_path.replace(evidence_path)

    file_hash = calculate_sha256(evidence_path)

    hash_path = evidence_path.with_suffix(
        ".json.sha256"
    )

    with open(
        hash_path,
        "w",
        encoding="utf-8"
    ) as file:

        file.write(
            f"{file_hash}  {evidence_path.name}\n"
        )

    manifest = {
        "platform": "UNKNOWN-X",
        "evidence_id": evidence_id,
        "evidence_filename": evidence_path.name,
        "collection_timestamp": evidence[
            "collection_timestamp"
        ],
        "sha256": file_hash,
        "integrity_status": "BASELINE_CREATED"
    }

    manifest_path = (
        REPORT_DIR /
        f"windows_endpoint_{evidence_id}_manifest.json"
    )

    with open(
        manifest_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            manifest,
            file,
            indent=4
        )

    return evidence_path, hash_path, manifest_path, file_hash


def main():

    print("\nUNKNOWN-X ENDPOINT EVIDENCE COLLECTOR")
    print("=" * 50)

    try:

        evidence = collect_endpoint_evidence()

        (
            evidence_path,
            hash_path,
            manifest_path,
            file_hash
        ) = save_evidence(evidence)

        print("\nEVIDENCE COLLECTION COMPLETED")
        print("=" * 40)

        print(
            "Evidence ID:",
            evidence["evidence_id"]
        )

        print(
            "Collection Status:",
            evidence["collection_status"]
        )

        print(
            "Evidence File:",
            evidence_path
        )

        print(
            "SHA-256:",
            file_hash
        )

        print(
            "Hash File:",
            hash_path
        )

        print(
            "Manifest:",
            manifest_path
        )

    except Exception as error:

        print("\nEVIDENCE COLLECTION FAILED")
        print("Error:", str(error))


if __name__ == "__main__":
    main()
