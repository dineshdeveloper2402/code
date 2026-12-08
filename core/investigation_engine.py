import hashlib
import json
import subprocess
import sys
import os
import time

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORT_DIR = BASE_DIR / "reports"

TIMEOUT = 120


MODULES = [
    ("Evidence Integrity", "core/evidence_auditor.py",
     ["verify"], None),

    ("Metadata Analysis", "core/metadata_analyzer.py",
     [], "metadata_report"),

    ("File Type Detection", "core/file_type_detector.py",
     [], "file_type_report"),

    ("Suspicious Indicator Scan", "core/suspicious_scanner.py",
     [], "suspicious_report"),

    ("Forensic Timeline", "core/forensic_timeline.py",
     [], "forensic_timeline"),

    ("String Extraction", "core/string_extractor.py",
     [], "string_report"),

    ("IOC Extraction", "core/ioc_extractor.py",
     [], "ioc_report"),

    ("Entropy Analysis", "core/entropy_analyzer.py",
     [], "entropy_report"),

    ("PE Static Analysis", "core/pe_analyzer.py",
     [], "pe_report"),

    ("YARA Scan", "core/yara_scanner.py",
     [], "yara_report"),

    ("Investigation Summary", "core/investigation_summary.py",
     [], "investigation_summary"),

    ("Risk Assessment", "core/risk_scorer.py",
     [], "risk_report"),

    ("Forensic Report", "core/report_generator.py",
     [], "forensic_report"),

    ("Report Correlation", "core/report_correlator.py",
     [], "correlation_report"),

    ("Reliability Assessment", "core/reliability_engine.py",
     [], "reliability_report"),

    ("Evidence Cross-Verification",
     "core/evidence_cross_verifier.py",
     [], "cross_verification_report"),

    ("Master Investigation Report",
     "core/master_report_generator.py",
     [], "master_investigation_report")
]


def calculate_sha256(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def load_json(path):

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def validate_evidence(evidence_id):

    if not REGISTRY.is_file():
        raise FileNotFoundError(
            "Evidence registry not found."
        )

    registry = load_json(REGISTRY)

    if not isinstance(registry, dict):
        raise ValueError(
            "Invalid evidence registry structure."
        )

    records = registry.get("evidence")

    if not isinstance(records, list):
        raise ValueError(
            "Invalid evidence records."
        )

    record = next(
        (
            item for item in records
            if isinstance(item, dict)
            and item.get("evidence_id") == evidence_id
        ),
        None
    )

    if record is None:
        raise ValueError(
            "Evidence ID not found."
        )

    filename = record.get("stored_filename", "")

    if (
        not isinstance(filename, str)
        or not filename
        or Path(filename).name != filename
    ):
        raise ValueError(
            "Invalid evidence filename."
        )

    evidence_path = EVIDENCE_DIR / filename

    if not evidence_path.is_file():
        raise FileNotFoundError(
            "Evidence file not found."
        )

    expected_hash = record.get("sha256", "")

    if (
        not isinstance(expected_hash, str)
        or len(expected_hash) != 64
    ):
        raise ValueError(
            "Invalid evidence SHA-256."
        )

    actual_hash = calculate_sha256(evidence_path)

    if actual_hash.lower() != expected_hash.lower():
        raise ValueError(
            "Evidence integrity verification failed."
        )

    return filename


def extract_report_evidence_id(data):

    for key in (
        "evidence_id",
        "investigation_id",
        "master_report_id"
    ):

        value = data.get(key)

        if isinstance(value, str) and value:
            return value

    for container_key in (
        "evidence",
        "case_information"
    ):

        container = data.get(container_key)

        if isinstance(container, dict):

            value = container.get("evidence_id")

            if isinstance(value, str) and value:
                return value

    return None


def validate_report(
    path,
    evidence_id,
    previous_mtime,
    execution_started_ns=None
):

    if not path.is_file():
        return {
            "valid": False,
            "reason": "REPORT_MISSING"
        }

    try:

        current_stat = path.stat()
        current_hash = calculate_sha256(path)

        if previous_mtime is not None:

            if current_stat.st_mtime_ns == previous_mtime:

                return {
                    "valid": False,
                    "reason": "REPORT_NOT_UPDATED"
                }

        if execution_started_ns is not None:

            if current_stat.st_mtime_ns < execution_started_ns:

                return {
                    "valid": False,
                    "reason": "REPORT_NOT_FRESH"
                }

        data = load_json(path)

        if not isinstance(data, dict):

            return {
                "valid": False,
                "reason": "INVALID_JSON_STRUCTURE"
            }

        report_id = extract_report_evidence_id(data)

        if report_id is None:

            return {
                "valid": False,
                "reason": "EVIDENCE_ID_MISSING"
            }

        if report_id != evidence_id:

            return {
                "valid": False,
                "reason": "EVIDENCE_ID_MISMATCH"
            }

        return {
            "valid": True,
            "reason": "REPORT_VALID",
            "sha256": current_hash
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


def run_module(name, script, arguments, report_suffix, evidence_id):

    script_path = BASE_DIR / script

    if not script_path.is_file():

        return {
            "module": name,
            "status": "MISSING",
            "report_validation": "NOT_RUN"
        }

    report_path = None
    previous_mtime = None

    try:

        if report_suffix:

            report_path = (
                REPORT_DIR /
                f"{evidence_id}_{report_suffix}.json"
            )

            if report_path.is_file():
                previous_mtime = report_path.stat().st_mtime_ns

        command = [
            sys.executable,
            str(script_path),
            *arguments,
            evidence_id
        ]

        print("\n" + "=" * 55)
        print("RUNNING:", name)
        print("=" * 55)

        module_started_ns = time.time_ns()

        result = subprocess.run(
            command,
            cwd=BASE_DIR,
            timeout=TIMEOUT,
            check=False
        )

        if result.returncode != 0:

            return {
                "module": name,
                "status": "FAILED",
                "return_code": result.returncode,
                "report_validation": "NOT_RUN"
            }

        if report_path is None:

            return {
                "module": name,
                "status": "SUCCESS",
                "report_validation": "NOT_REQUIRED"
            }

        validation = validate_report(
            report_path,
            evidence_id,
            previous_mtime,
            module_started_ns
        )

        if not validation["valid"]:

            print(
                "[REPORT VALIDATION FAILED]",
                name,
                validation["reason"]
            )

            return {
                "module": name,
                "status": "FAILED",
                "return_code": 0,
                "report_validation": validation["reason"]
            }

        print("[SUCCESS]", name)
        print("[REPORT VERIFIED]", report_path.name)

        return {
            "module": name,
            "status": "SUCCESS",
            "return_code": 0,
            "report_validation": "PASS",
            "report_sha256": validation["sha256"]
        }

    except subprocess.TimeoutExpired:

        return {
            "module": name,
            "status": "TIMEOUT",
            "report_validation": "NOT_RUN"
        }

    except OSError as error:

        return {
            "module": name,
            "status": "ERROR",
            "error": str(error),
            "report_validation": "NOT_RUN"
        }


def write_report_with_checksum(report_path, report):

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    temp_report = report_path.with_name(
        report_path.name + ".tmp"
    )

    temp_checksum = Path(
        str(report_path) + ".sha256.tmp"
    )

    checksum_path = Path(
        str(report_path) + ".sha256"
    )

    try:

        with temp_report.open(
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False
            )

            file.flush()
            os.fsync(file.fileno())

        report_hash = calculate_sha256(temp_report)

        with temp_checksum.open(
            "w",
            encoding="utf-8"
        ) as file:

            file.write(
                report_hash + "  " + report_path.name + "\n"
            )

            file.flush()
            os.fsync(file.fileno())

        temp_report.replace(report_path)
        temp_checksum.replace(checksum_path)

        return report_hash

    finally:

        if temp_report.exists():
            temp_report.unlink()

        if temp_checksum.exists():
            temp_checksum.unlink()


def main():

    if len(sys.argv) != 2:

        print(
            "Usage: python core/investigation_engine.py "
            "<EVIDENCE_ID>"
        )

        sys.exit(1)

    evidence_id = sys.argv[1]

    print("\nUNKNOWN-X ADVANCED INVESTIGATION ENGINE")
    print("=" * 55)

    try:

        filename = validate_evidence(evidence_id)

    except (
        OSError,
        ValueError,
        UnicodeError,
        json.JSONDecodeError
    ) as error:

        print("Investigation cannot start:", error)
        sys.exit(1)

    print("Evidence ID:", evidence_id)
    print("Evidence File:", filename)
    print("Evidence Integrity: VERIFIED")

    started_at = datetime.now(
        timezone.utc
    ).isoformat()

    print("\nStarting investigation...")

    results = []

    for name, script, extra_args, report_suffix in MODULES:

        result = run_module(
            name,
            script,
            extra_args,
            report_suffix,
            evidence_id
        )

        results.append(result)

        if result["status"] != "SUCCESS":

            print(
                "[MODULE FAILURE]",
                name,
                result["status"]
            )

    successful = sum(
        item["status"] == "SUCCESS"
        for item in results
    )

    failed = len(results) - successful

    report = {

        "platform": "UNKNOWN-X",

        "analysis_type": "AUTOMATED_INVESTIGATION",

        "investigation_id": evidence_id,

        "filename": filename,

        "started_at": started_at,

        "completed_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "total_modules": len(results),

        "successful_modules": successful,

        "failed_modules": failed,

        "overall_status": (
            "COMPLETED"
            if failed == 0
            else "COMPLETED_WITH_ERRORS"
        ),

        "module_results": results,

        "limitations": [

            "Automated results require expert review.",

            "Static analysis does not prove malware infection.",

            "Suspicious evidence is never executed.",

            "Module success does not guarantee analytical accuracy.",

            "Report freshness is checked using file modification time.",

            "Local reports and checksums are not independently tamper-proof."

        ]
    }

    report_path = (
        REPORT_DIR /
        f"{evidence_id}_automated_investigation.json"
    )

    try:

        report_hash = write_report_with_checksum(
            report_path,
            report
        )

    except OSError as error:

        print("\nFATAL: Investigation report write failed.")
        print(error)
        sys.exit(1)

    print("\n" + "=" * 55)
    print("AUTOMATED INVESTIGATION RESULTS")
    print("=" * 55)

    print("Total Modules:", len(results))
    print("Successful:", successful)
    print("Failed:", failed)

    print("Overall Status:", report["overall_status"])

    print("\nInvestigation Report:", report_path)
    print("SHA-256:", report_hash)

    print(
        "Checksum:",
        str(report_path) + ".sha256"
    )

    print("\nUNKNOWN-X INVESTIGATION FINISHED")

    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
