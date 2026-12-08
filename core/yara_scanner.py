import json
import hashlib
import sys

from pathlib import Path
from datetime import datetime, timezone

import yara

BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
RULES_FILE = BASE_DIR / "rules" / "unknownx_basic_rules.yar"
REPORTS_DIR = BASE_DIR / "reports"

MAX_BYTES = 20 * 1024 * 1024
YARA_TIMEOUT = 10


def calculate_sha256(data):
    return hashlib.sha256(data).hexdigest()


def load_evidence(evidence_id):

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

    if not stored_name or Path(stored_name).name != stored_name:
        raise ValueError("Invalid evidence filename.")

    evidence_path = EVIDENCE_DIR / stored_name

    if not evidence_path.is_file():
        raise FileNotFoundError("Evidence file not found.")

    with open(evidence_path, "rb") as file:
        data = file.read(MAX_BYTES + 1)

    truncated = len(data) > MAX_BYTES

    if truncated:
        data = data[:MAX_BYTES]

    return stored_name, data, truncated


def scan_with_yara(data):

    rules = yara.compile(filepath=str(RULES_FILE))

    matches = rules.match(
        data=data,
        timeout=YARA_TIMEOUT
    )

    results = []

    for match in matches:

        results.append({
            "rule": match.rule,
            "namespace": match.namespace,
            "tags": list(match.tags),
            "metadata": dict(match.meta)
        })

    return results


def main():

    if len(sys.argv) != 2:
        print(
            "Usage: python core/yara_scanner.py <EVIDENCE_ID>"
        )
        sys.exit(1)

    evidence_id = sys.argv[1]

    try:

        if not RULES_FILE.is_file():
            raise FileNotFoundError("YARA rules file not found.")

        stored_name, data, truncated = load_evidence(
            evidence_id
        )

        matches = scan_with_yara(data)

        report = {
            "platform": "UNKNOWN-X",
            "analysis_type": "YARA_STATIC_SCAN",
            "evidence_id": evidence_id,
            "filename": stored_name,
            "analysis_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "bytes_scanned": len(data),
            "scan_truncated": truncated,
            "sha256_scanned_data": calculate_sha256(data),
            "rules_file": str(
                RULES_FILE.relative_to(BASE_DIR)
            ),
            "yara_version": yara.__version__,
            "total_matches": len(matches),
            "matched_rules": matches,
            "assessment": (
                "YARA_RULE_MATCHES_FOUND"
                if matches
                else "NO_YARA_RULE_MATCHES"
            ),
            "limitations": [
                "YARA results depend on the quality of local rules.",
                "A rule match does not prove malware infection.",
                "No rule match does not prove a file is safe.",
                "Only the first 20 MB is examined.",
                "No evidence file is executed.",
                "No network connections are made."
            ]
        }

        REPORTS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        report_path = REPORTS_DIR / (
            f"{evidence_id}_yara_report.json"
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

        print("\nUNKNOWN-X YARA SCANNER")
        print("----------------------")

        print("Evidence ID:", evidence_id)
        print("Filename:", stored_name)
        print("Bytes Scanned:", len(data))
        print("YARA Version:", yara.__version__)
        print("Total Rule Matches:", len(matches))

        for match in matches:
            print("Matched Rule:", match["rule"])

        print("Truncated:", truncated)
        print("Assessment:", report["assessment"])
        print("Report:", report_path)

        print("\nYARA SCAN COMPLETED")

    except yara.TimeoutError:
        print("YARA scan failed: Analysis timed out.")
        sys.exit(1)

    except (
        yara.Error,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        json.JSONDecodeError
    ) as error:

        print("YARA scan failed:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
