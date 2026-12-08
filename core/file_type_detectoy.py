import json
import mimetypes
import sys

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = BASE_DIR / "evidence"
REGISTRY = EVIDENCE_DIR / "registry.json"
REPORT_DIR = BASE_DIR / "reports"


SIGNATURES = [
    (b"\x7fELF", "ELF Executable", [".elf", ".so"]),
    (b"MZ", "Windows PE/DOS Executable", [".exe", ".dll", ".sys"]),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", [".png"]),
    (b"\xff\xd8\xff", "JPEG Image", [".jpg", ".jpeg"]),
    (b"GIF87a", "GIF Image", [".gif"]),
    (b"GIF89a", "GIF Image", [".gif"]),
    (b"%PDF-", "PDF Document", [".pdf"]),
    (b"PK\x03\x04", "ZIP Archive", [".zip", ".docx", ".xlsx", ".pptx"]),
    (b"\x1f\x8b", "GZIP Archive", [".gz", ".tgz"]),
    (b"SQLite format 3", "SQLite Database", [".db", ".sqlite"]),
    (b"Rar!\x1a\x07", "RAR Archive", [".rar"]),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", [".7z"]),
    (b"BM", "BMP Image", [".bmp"]),
    (b"OggS", "Ogg Media", [".ogg", ".oga", ".ogv"]),
    (b"fLaC", "FLAC Audio", [".flac"]),
]


def identify_file_type(path):
    with open(path, "rb") as file:
        header = file.read(64)

    for signature, file_type, extensions in SIGNATURES:
        if header.startswith(signature):
            return file_type, extensions

    return "Unknown / Unidentified", []


def analyze(evidence_id):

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
        raise FileNotFoundError("Evidence file missing.")

    actual_type, valid_extensions = identify_file_type(path)

    extension = path.suffix.lower()
    mime_type, _ = mimetypes.guess_type(path.name)

    if actual_type == "Unknown / Unidentified":
        status = "UNKNOWN_FILE_TYPE"
    elif extension in valid_extensions:
        status = "MATCH"
    else:
        status = "EXTENSION_MISMATCH"

    report = {
        "platform": "UNKNOWN-X",
        "analysis_type": "FILE_TYPE_MISMATCH_DETECTION",
        "evidence_id": evidence_id,
        "analysis_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "filename": path.name,
        "extension": extension,
        "detected_file_type": actual_type,
        "expected_extensions": valid_extensions,
        "mime_type_guess": mime_type,
        "detection_status": status,
        "security_note": (
            "A mismatch may indicate file disguise, but does not "
            "prove malicious activity."
        ),
        "limitations": [
            "Signature detection examines only the file header.",
            "Some formats share signatures.",
            "MIME type is a filename-based guess.",
            "Unknown files require further analysis.",
            "The evidence file is never executed."
        ]
    }

    REPORT_DIR.mkdir(exist_ok=True)

    output = REPORT_DIR / (
        evidence_id + "_file_type_report.json"
    )

    output.write_text(json.dumps(report, indent=4))

    print("\nUNKNOWN-X FILE TYPE ANALYSIS")
    print("----------------------------")
    print("Evidence ID:", evidence_id)
    print("Filename:", path.name)
    print("Detected Type:", actual_type)
    print("Extension:", extension)
    print("MIME Guess:", mime_type)
    print("Detection Status:", status)
    print("Report:", output)
    print("\nFILE TYPE ANALYSIS COMPLETED")


if __name__ == "__main__":

    if len(sys.argv) != 2:
        print("Usage: python core/file_type_detector.py EVIDENCE_ID")
        sys.exit(1)

    try:
        analyze(sys.argv[1])

    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("Analysis failed:", error)
        sys.exit(1)
