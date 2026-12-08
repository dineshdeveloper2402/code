import hashlib
import json
import mimetypes
import sys

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = BASE_DIR / "evidence"
REGISTRY = EVIDENCE_DIR / "registry.json"
REPORT_DIR = BASE_DIR / "reports"


SIGNATURES = {
    b"\x7fELF": "ELF Executable",
    b"MZ": "Windows PE/DOS Executable",
    b"\x89PNG\r\n\x1a\n": "PNG Image",
    b"\xff\xd8\xff": "JPEG Image",
    b"GIF87a": "GIF Image",
    b"GIF89a": "GIF Image",
    b"%PDF": "PDF Document",
    b"PK\x03\x04": "ZIP Archive",
    b"\x1f\x8b": "GZIP Archive",
    b"SQLite format 3": "SQLite Database",
    b"RIFF": "RIFF Container"
}


def calculate_sha256(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)

    return digest.hexdigest()


def identify_signature(path):
    with open(path, "rb") as file:
        header = file.read(8192)

    for signature, file_type in SIGNATURES.items():
        if header.startswith(signature):
            return file_type

    try:
        header.decode("utf-8")
        return "UTF-8 Text"
    except UnicodeDecodeError:
        return "Unknown / Unidentified"

def analyze_evidence(evidence_id):

    with open(REGISTRY, "r") as file:
        registry = json.load(file)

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

    path = EVIDENCE_DIR / stored_name

    if not path.is_file():
        raise FileNotFoundError("Evidence file is missing.")

    stat = path.stat()

    signature_type = identify_signature(path)
    extension = path.suffix.lower()

    mime_type, _ = mimetypes.guess_type(path.name)

    expected_hash = record.get("sha256")
    actual_hash = calculate_sha256(path)

    report = {
        "platform": "UNKNOWN-X",
        "analysis_type": "EVIDENCE_METADATA_ANALYSIS",
        "evidence_id": evidence_id,
        "analysis_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "metadata": {
            "filename": path.name,
            "extension": extension,
            "size_bytes": stat.st_size,
            "modified_timestamp": datetime.fromtimestamp(
                stat.st_mtime, timezone.utc
            ).isoformat(),
            "metadata_change_timestamp": datetime.fromtimestamp(
                stat.st_ctime, timezone.utc
            ).isoformat(),
            "permissions": oct(stat.st_mode & 0o777),
            "mime_type_guess": mime_type
        },

        "file_signature": signature_type,

        "extension_mismatch": (
            "YES"
            if mime_type and signature_type != "Unknown / Unidentified"
            and (
                (signature_type == "PNG Image" and extension != ".png")
                or (signature_type == "JPEG Image" and extension not in [".jpg", ".jpeg"])
                or (signature_type == "PDF Document" and extension != ".pdf")
                or (signature_type == "ELF Executable" and extension != ".elf")
                or (signature_type == "Windows PE/DOS Executable" and extension != ".exe")
            )
            else "NOT_DETECTED"
        ),

        "integrity": {
            "expected_sha256": expected_hash,
            "current_sha256": actual_hash,
            "status": (
                "VERIFIED"
                if expected_hash == actual_hash
                else "MODIFIED"
            )
        },

        "limitations": [
            "File signature identification is basic.",
            "Extension mismatch detection is not exhaustive.",
            "Metadata timestamps are system-reported.",
            "This analysis does not execute the evidence file."
        ]
    }

    REPORT_DIR.mkdir(exist_ok=True)

    output = REPORT_DIR / (
        evidence_id + "_metadata_report.json"
    )

    output.write_text(json.dumps(report, indent=4))

    report_hash = calculate_sha256(output)

    checksum_path = Path(str(output) + ".sha256")

    checksum_path.write_text(
        report_hash + "  " + output.name + "\n",
        encoding="utf-8"
    )

    print("\nUNKNOWN-X METADATA ANALYSIS")
    print("---------------------------")
    print("Evidence ID:", evidence_id)
    print("File:", path.name)
    print("Signature:", signature_type)
    print("Extension Mismatch:", report["extension_mismatch"])
    print("Integrity:", report["integrity"]["status"])
    print("Report:", output)
    print("\nMETADATA ANALYSIS SUCCESSFUL")


if __name__ == "__main__":

    if len(sys.argv) != 2:
        print("Usage: python core/metadata_analyzer.py EVIDENCE_ID")
        sys.exit(1)

    try:
        analyze_evidence(sys.argv[1])

    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("Analysis failed:", error)
        sys.exit(1)
