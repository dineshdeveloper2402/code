import json
import mimetypes
import hashlib
import sys

from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

EVIDENCE_DIR = BASE_DIR / "evidence"
REGISTRY = EVIDENCE_DIR / "registry.json"
REPORT_DIR = BASE_DIR / "reports"

MAX_HEADER_SIZE = 8192

SIGNATURES = [
    (b"\x7fELF", "ELF Executable", [".elf", ".so"]),
    (b"MZ", "Windows PE/DOS Executable", [".exe", ".dll", ".sys"]),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", [".png"]),
    (b"\xff\xd8\xff", "JPEG Image", [".jpg", ".jpeg"]),
    (b"GIF87a", "GIF Image", [".gif"]),
    (b"GIF89a", "GIF Image", [".gif"]),
    (b"%PDF-", "PDF Document", [".pdf"]),
    (b"PK\x03\x04", "ZIP Archive", [".zip", ".docx", ".xlsx", ".pptx", ".jar"]),
    (b"\x1f\x8b", "GZIP Archive", [".gz", ".tgz"]),
    (b"SQLite format 3", "SQLite Database", [".db", ".sqlite"]),
    (b"Rar!\x1a\x07", "RAR Archive", [".rar"]),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", [".7z"]),
    (b"BM", "BMP Image", [".bmp"]),
    (b"OggS", "Ogg Media", [".ogg", ".oga", ".ogv"]),
    (b"fLaC", "FLAC Audio", [".flac"]),
    (b"RIFF", "RIFF Container", [".wav", ".avi", ".webp"]),
    (b"\x00asm", "WebAssembly Binary", [".wasm"]),
    (b"\xca\xfe\xba\xbe", "Java Class File", [".class"]),
    (b"ID3", "MP3 Audio", [".mp3"]),
    (b"\xff\xfb", "MP3 Audio", [".mp3"]),
    (b"\xff\xf3", "MP3 Audio", [".mp3"]),
    (b"\xff\xf2", "MP3 Audio", [".mp3"]),
]

TEXT_EXTENSIONS = [
    ".txt", ".log", ".csv", ".json",
    ".xml", ".html", ".py", ".md",
    ".yaml", ".yml", ".ini", ".conf", ".sh"
]


def calculate_sha256(path):

    digest = hashlib.sha256()

    with open(path, "rb") as file:

        while True:

            chunk = file.read(1024 * 1024)

            if not chunk:
                break

            digest.update(chunk)

    return digest.hexdigest()


def identify_file_type(path):

    with open(path, "rb") as file:
        header = file.read(MAX_HEADER_SIZE)

    if not header:
        return "Empty File", []

    for signature, file_type, extensions in SIGNATURES:

        if header.startswith(signature):

            return file_type, extensions

    try:

        text = header.decode("utf-8", errors="strict")

        if all(
            character.isprintable() or character in "\n\r\t"
            for character in text
        ):

            return "UTF-8 Text", TEXT_EXTENSIONS

    except UnicodeDecodeError:
        pass

    return "Unknown / Unidentified", []


def analyze(evidence_id):

    with open(REGISTRY, "r", encoding="utf-8") as file:
        registry = json.load(file)

    if not isinstance(registry, dict):
        raise ValueError("Invalid evidence registry.")

    records = registry.get("evidence", [])

    if not isinstance(records, list):
        raise ValueError("Invalid evidence records.")

    record = next(
        (
            item for item in records
            if isinstance(item, dict)
            and item.get("evidence_id") == evidence_id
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

    file_hash = calculate_sha256(path)

    expected_hash = record.get("sha256", "")

    integrity_verified = (
        bool(expected_hash)
        and file_hash == expected_hash
    )

    if actual_type == "Empty File":

        status = "EMPTY_FILE"

    elif actual_type == "Unknown / Unidentified":

        status = "UNKNOWN_FILE_TYPE"

    elif extension in valid_extensions:

        status = "MATCH"

    else:

        status = "EXTENSION_MISMATCH"

    report = {

        "platform": "UNKNOWN-X",

        "analysis_type": "ADVANCED_FILE_SIGNATURE_INTELLIGENCE",

        "evidence_id": evidence_id,

        "analysis_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "filename": path.name,

        "file_size_bytes": path.stat().st_size,

        "extension": extension,

        "detected_file_type": actual_type,

        "expected_extensions": valid_extensions,

        "mime_type_guess": mime_type,

        "sha256": file_hash,

        "registry_integrity_verified": integrity_verified,

        "detection_status": status,

        "security_note": (
            "Extension mismatch may indicate file disguise. "
            "It does not independently prove malicious activity."
        ),

        "limitations": [

            "Signature detection examines only the file header.",

            "Some file formats share signatures.",

            "MIME type is a filename-based guess.",

            "A matching signature does not prove file authenticity.",

            "Unknown files require further analysis.",

            "The evidence file is never executed."

        ]

    }

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    output = REPORT_DIR / (
        evidence_id + "_file_type_report.json"
    )

    with open(
        output,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(report, file, indent=4)

    report_hash = hashlib.sha256(
        output.read_bytes()
    ).hexdigest()

    checksum_path = Path(str(output) + ".sha256")

    checksum_path.write_text(
        report_hash + "  " + output.name + "\n",
        encoding="utf-8"
    )

    print("\nUNKNOWN-X ADVANCED FILE SIGNATURE INTELLIGENCE")
    print("----------------------------------------------")

    print("Evidence ID:", evidence_id)
    print("Filename:", path.name)
    print("Size:", path.stat().st_size, "bytes")

    print("Detected Type:", actual_type)
    print("Extension:", extension)

    print("MIME Guess:", mime_type)

    print("SHA-256:", file_hash)

    print("Integrity:", "VERIFIED" if integrity_verified else "FAILED")

    print("Detection Status:", status)

    print("Report:", output)

    print("\nSIGNATURE ANALYSIS COMPLETED")


if __name__ == "__main__":

    if len(sys.argv) != 2:

        print(
            "Usage: python core/file_type_detector.py EVIDENCE_ID"
        )

        sys.exit(1)

    try:

        analyze(sys.argv[1])

    except (
        OSError,
        ValueError,
        KeyError,
        json.JSONDecodeError
    ) as error:

        print("Analysis failed:", error)

        sys.exit(1)
