import json
import math
import hashlib
import sys

from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORTS_DIR = BASE_DIR / "reports"

MAX_BYTES = 20 * 1024 * 1024
CHUNK_SIZE = 4096


def calculate_entropy(data):
    if not data:
        return 0.0

    frequencies = Counter(data)
    total = len(data)

    entropy = 0.0

    for count in frequencies.values():
        probability = count / total
        entropy -= probability * math.log2(probability)

    return round(entropy, 6)


def calculate_sha256(data):
    return hashlib.sha256(data).hexdigest()


def analyze_sections(data):

    sections = []

    for offset in range(0, len(data), CHUNK_SIZE):

        chunk = data[offset:offset + CHUNK_SIZE]

        sections.append({
            "offset": offset,
            "size": len(chunk),
            "entropy": calculate_entropy(chunk)
        })

    return sections


def classify_entropy(value):

    if value >= 7.5:
        return "HIGH"

    elif value >= 6.0:
        return "MODERATE"

    return "LOW"


def main():

    if len(sys.argv) != 2:
        print(
            "Usage: python core/entropy_analyzer.py <EVIDENCE_ID>"
        )
        sys.exit(1)

    evidence_id = sys.argv[1]

    try:

        with open(REGISTRY, "r", encoding="utf-8") as file:
            registry = json.load(file)

        if not isinstance(registry, dict):
            raise ValueError("Invalid registry structure.")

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

        if (
            not stored_name
            or Path(stored_name).name != stored_name
        ):
            raise ValueError("Invalid evidence filename.")

        evidence_path = EVIDENCE_DIR / stored_name

        if not evidence_path.is_file():
            raise FileNotFoundError("Evidence file not found.")

        with open(evidence_path, "rb") as file:
            data = file.read(MAX_BYTES + 1)

        truncated = len(data) > MAX_BYTES

        if truncated:
            data = data[:MAX_BYTES]

        overall_entropy = calculate_entropy(data)

        sections = analyze_sections(data)

        high_sections = sum(
            1 for section in sections
            if section["entropy"] >= 7.5
        )

        assessment = classify_entropy(overall_entropy)

        report = {
            "platform": "UNKNOWN-X",
            "analysis_type": "ENTROPY_ANALYSIS",
            "evidence_id": evidence_id,
            "filename": stored_name,
            "analysis_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "bytes_scanned": len(data),
            "scan_truncated": truncated,
            "sha256_scanned_data": calculate_sha256(data),
            "overall_entropy": overall_entropy,
            "entropy_scale": "0 to 8 bits per byte",
            "entropy_assessment": assessment,
            "section_size": CHUNK_SIZE,
            "total_sections": len(sections),
            "high_entropy_sections": high_sections,
            "sections": sections,
            "limitations": [
                "Entropy is a statistical indicator only.",
                "High entropy does not prove malware.",
                "Compression and encryption can produce high entropy.",
                "Only the first 20 MB is examined.",
                "No evidence file is executed."
            ]
        }

        REPORTS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        report_path = REPORTS_DIR / (
            f"{evidence_id}_entropy_report.json"
        )

        with open(
            report_path,
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(report, file, indent=4)

        report_hash = hashlib.sha256(
            report_path.read_bytes()
        ).hexdigest()

        checksum_path = Path(str(report_path) + ".sha256")

        checksum_path.write_text(
            report_hash + "  " + report_path.name + "\n",
            encoding="utf-8"
        )

        print("\nUNKNOWN-X ENTROPY ANALYZER")
        print("--------------------------")

        print("Evidence ID:", evidence_id)
        print("Filename:", stored_name)
        print("Bytes Scanned:", len(data))
        print("Overall Entropy:", overall_entropy)
        print("Assessment:", assessment)
        print("Total Sections:", len(sections))
        print("High Entropy Sections:", high_sections)
        print("Truncated:", truncated)

        print("\nReport:", report_path)
        print("\nENTROPY ANALYSIS COMPLETED")

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        json.JSONDecodeError
    ) as error:

        print("Entropy analysis failed:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
