import hashlib
import json
import re
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORT_DIR = BASE_DIR / "reports"


def calculate_sha256(path):

    digest = hashlib.sha256()

    with Path(path).open("rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def load_json(path):

    with Path(path).open("r", encoding="utf-8") as file:
        return json.load(file)


def validate_json(path):

    path = Path(path)

    if not path.is_file():
        return {
            "valid": False,
            "reason": "REPORT_MISSING"
        }

    try:
        data = load_json(path)

        if not isinstance(data, dict):
            return {
                "valid": False,
                "reason": "INVALID_JSON_STRUCTURE"
            }

        return {
            "valid": True,
            "data": data,
            "reason": None
        }

    except (
        OSError,
        ValueError,
        UnicodeError,
        json.JSONDecodeError
    ) as error:

        return {
            "valid": False,
            "reason": str(error)
        }


def validate_checksum(report_path):

    report_path = Path(report_path)

    checksum_paths = [
        Path(str(report_path) + ".sha256"),
        report_path.with_suffix(".json.sha256")
    ]

    checksum_path = next(
        (
            item for item in checksum_paths
            if item.is_file()
        ),
        None
    )

    if checksum_path is None:
        return {
            "status": "MISSING",
            "expected": None,
            "actual": None
        }

    try:
        checksum_text = checksum_path.read_text(
            encoding="utf-8"
        ).strip()

    except (OSError, UnicodeError) as error:
        return {
            "status": "INVALID_CHECKSUM_FORMAT",
            "reason": str(error)
        }

    parts = checksum_text.split()

    if not parts or not re.fullmatch(
        r"[a-fA-F0-9]{64}",
        parts[0]
    ):
        return {
            "status": "INVALID_CHECKSUM_FORMAT",
            "expected": None,
            "actual": None
        }

    expected_hash = parts[0].lower()

    if not report_path.is_file():
        return {
            "status": "MISSING",
            "expected": expected_hash,
            "actual": None
        }

    try:
        actual_hash = calculate_sha256(report_path)

    except OSError as error:
        return {
            "status": "ERROR",
            "reason": str(error)
        }

    if actual_hash.lower() != expected_hash:
        return {
            "status": "MISMATCH",
            "expected": expected_hash,
            "actual": actual_hash
        }

    return {
        "status": "VERIFIED",
        "expected": expected_hash,
        "actual": actual_hash
    }


def validate_evidence(evidence_id, report_data=None):

    if not REGISTRY.is_file():
        return "REGISTRY_MISSING"

    try:
        registry = load_json(REGISTRY)

    except (
        OSError,
        ValueError,
        UnicodeError,
        json.JSONDecodeError
    ):
        return "REGISTRY_INVALID"

    if not isinstance(registry, dict):
        return "REGISTRY_INVALID"

    records = registry.get("evidence")

    if not isinstance(records, list):
        return "REGISTRY_INVALID"

    if report_data is not None:

        if not isinstance(report_data, dict):
            return "EVIDENCE_ID_MISMATCH"

        report_evidence_id = report_data.get("evidence_id")

        if (
            report_evidence_id is not None
            and report_evidence_id != evidence_id
        ):
            return "EVIDENCE_ID_MISMATCH"

    record = next(
        (
            item for item in records
            if isinstance(item, dict)
            and item.get("evidence_id") == evidence_id
        ),
        None
    )

    if record is None:
        return "EVIDENCE_NOT_FOUND"

    filename = record.get("stored_filename")

    if (
        not isinstance(filename, str)
        or not filename
        or Path(filename).name != filename
        or filename in (".", "..")
    ):
        return "INVALID_EVIDENCE_FILENAME"

    evidence_path = EVIDENCE_DIR / filename

    if not evidence_path.is_file():
        return "EVIDENCE_FILE_MISSING"

    expected_hash = record.get("sha256")

    if (
        not isinstance(expected_hash, str)
        or not re.fullmatch(r"[a-fA-F0-9]{64}", expected_hash)
    ):
        return "INVALID_REGISTRY_HASH"

    try:
        actual_hash = calculate_sha256(evidence_path)

    except OSError:
        return "EVIDENCE_FILE_MISSING"

    if actual_hash.lower() != expected_hash.lower():
        return "EVIDENCE_HASH_MISMATCH"

    return "VERIFIED"


def validate_report(path, evidence_id=None):

    path = Path(path)

    result = {
        "report": str(path),
        "json_status": "NOT_CHECKED",
        "checksum_status": "NOT_CHECKED",
        "evidence_status": "NOT_CHECKED",
        "overall_status": "FAILED"
    }

    if not path.is_file():

        result["json_status"] = "REPORT_MISSING"

        result["checksum_status"] = (
            validate_checksum(path)["status"]
        )

        return result

    json_result = validate_json(path)

    if not json_result["valid"]:

        result["json_status"] = "INVALID"
        result["json_reason"] = json_result["reason"]

        result["checksum_status"] = (
            validate_checksum(path)["status"]
        )

        return result

    result["json_status"] = "VALID"

    checksum_result = validate_checksum(path)

    result["checksum_status"] = checksum_result["status"]

    if evidence_id is not None:

        result["evidence_status"] = validate_evidence(
            evidence_id,
            json_result["data"]
        )

    else:
        result["evidence_status"] = "NOT_CHECKED"

    evidence_valid = result["evidence_status"] in (
        "VERIFIED",
        "NOT_CHECKED"
    )

    if (
        result["json_status"] == "VALID"
        and result["checksum_status"] == "VERIFIED"
        and evidence_valid
    ):
        result["overall_status"] = "PASS"

    return result


def main():

    import argparse

    parser = argparse.ArgumentParser(
        description="UNKNOWN-X Report Validator"
    )

    parser.add_argument(
        "report",
        help="Path to JSON report"
    )

    parser.add_argument(
        "--evidence-id",
        default=None,
        help="Optional evidence ID to validate"
    )

    args = parser.parse_args()

    result = validate_report(
        Path(args.report),
        args.evidence_id
    )

    print(json.dumps(result, indent=4))

    return 0 if result["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
