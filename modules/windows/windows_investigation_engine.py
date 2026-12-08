import hashlib
import json
import platform
import subprocess
import sys

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]

REPORT_DIR = BASE_DIR / "reports"

WINDOWS_MODULE_DIR = BASE_DIR / "modules" / "windows"


MODULES = [
    {"name": "System Intelligence", "file": "system_collector.py"},
    {"name": "Process Intelligence", "file": "process_intelligence.py"},
    {"name": "Network Intelligence", "file": "network_intelligence.py"},
    {"name": "Event Log Analyzer", "file": "event_log_analyzer.py"},
    {"name": "USB Forensics", "file": "usb_forensics.py"},
    {"name": "Persistence Audit", "file": "persistence_audit.py"},
    {"name": "Security Analyzer", "file": "security_analyzer.py"},
    {"name": "Investigation Timeline", "file": "investigation_timeline.py"},
    {"name": "Endpoint Evidence Collector", "file": "endpoint_evidence_collector.py"}
]


FAILURE_MARKERS = [
    "COLLECTION FAILED",
    "AUDIT FAILED",
    "ANALYSIS FAILED",
    "FORENSICS COLLECTION FAILED",
    "TIMELINE COLLECTION FAILED",
    "EVIDENCE COLLECTION FAILED",
    "ERROR:"
]


def calculate_sha256(file_path):

    digest = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def run_module(module):

    module_path = WINDOWS_MODULE_DIR / module["file"]

    result = {
        "module_name": module["name"],
        "module_file": module["file"],
        "status": "NOT_STARTED",
        "return_code": None,
        "execution_time_seconds": None,
        "output": "",
        "error": None
    }

    if not module_path.is_file():

        result["status"] = "MISSING"
        result["error"] = "Module file not found."

        return result

    start_time = datetime.now(timezone.utc)

    try:

        command = [
            sys.executable,
            "-m",
            "modules.windows." + module_path.stem
        ]

        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180,
            cwd=str(BASE_DIR)
        )

        duration = (
            datetime.now(timezone.utc) - start_time
        ).total_seconds()

        output = process.stdout.strip()
        error_output = process.stderr.strip()

        result["return_code"] = process.returncode

        result["execution_time_seconds"] = round(
            duration, 3
        )

        result["output"] = output[-5000:]

        result["error"] = error_output[-3000:] or None

        if process.returncode != 0:

            result["status"] = "FAILED"

        elif any(
            marker in output.upper()
            for marker in FAILURE_MARKERS
        ):

            result["status"] = "FAILED"

        elif not output:

            result["status"] = "FAILED"
            result["error"] = "Module returned empty output."

        else:

            result["status"] = "SUCCESS"

    except subprocess.TimeoutExpired:

        result["status"] = "TIMEOUT"
        result["error"] = "Module exceeded 180 seconds."

    except Exception as error:

        result["status"] = "ERROR"
        result["error"] = str(error)

    return result


def main():

    if platform.system() != "Windows":

        print(
            "ERROR: Windows Investigation Engine requires Windows."
        )

        sys.exit(1)

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print("\nUNKNOWN-X WINDOWS INVESTIGATION ENGINE")
    print("=" * 55)

    results = []

    for index, module in enumerate(MODULES, start=1):

        print(
            f"\n[{index}/{len(MODULES)}] Running: {module['name']}"
        )

        result = run_module(module)

        results.append(result)

        print("Status:", result["status"])

        if result["error"]:

            print("Details:", result["error"][:500])

    successful = sum(
        item["status"] == "SUCCESS"
        for item in results
    )

    failed = sum(
        item["status"] == "FAILED"
        for item in results
    )

    missing = sum(
        item["status"] == "MISSING"
        for item in results
    )

    errors = sum(
        item["status"] == "ERROR"
        for item in results
    )

    timeouts = sum(
        item["status"] == "TIMEOUT"
        for item in results
    )

    overall_status = (
        "COMPLETED"
        if successful == len(MODULES)
        else "PARTIAL"
    )

    report = {
        "platform": "UNKNOWN-X",
        "investigation_type": "WINDOWS_FORENSICS",
        "investigation_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_modules": len(MODULES),
        "successful_modules": successful,
        "failed_modules": failed,
        "missing_modules": missing,
        "error_modules": errors,
        "timeout_modules": timeouts,
        "overall_status": overall_status,
        "module_results": results,
        "limitations": [
            "Execution requires an authorized Windows endpoint.",
            "Some modules may require administrator privileges.",
            "Module success does not prove evidence completeness.",
            "Reports require independent validation.",
            "SHA-256 detects changes but does not authenticate the collector.",
            "A successful process exit does not independently verify collected data."
        ]
    }

    report_path = (
        REPORT_DIR / "windows_master_investigation_report.json"
    )

    with open(
        report_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    report_hash = calculate_sha256(report_path)

    hash_path = report_path.with_suffix(
        ".json.sha256"
    )

    with open(
        hash_path,
        "w",
        encoding="utf-8"
    ) as file:

        file.write(
            f"{report_hash}  {report_path.name}\n"
        )

    print("\n" + "=" * 55)
    print("UNKNOWN-X WINDOWS INVESTIGATION SUMMARY")
    print("=" * 55)

    print("Total Modules:", len(MODULES))
    print("Successful:", successful)
    print("Failed:", failed)
    print("Missing:", missing)
    print("Errors:", errors)
    print("Timeouts:", timeouts)

    print("Overall Status:", overall_status)

    print("\nMaster Report:", report_path)
    print("SHA-256:", report_hash)

    print("\nWINDOWS INVESTIGATION COMPLETED")


if __name__ == "__main__":
    main()
