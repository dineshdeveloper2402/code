import json
import platform
import subprocess

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
REPORT_DIR = BASE_DIR / "reports"


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

$processes = @(
    Get-CimInstance Win32_Process |
    Select-Object `
        Name,
        ProcessId,
        ParentProcessId,
        ExecutablePath,
        CreationDate,
        WorkingSetSize,
        HandleCount
)

$result = @{
    total_processes = $processes.Count
    processes = $processes
}

$result | ConvertTo-Json -Depth 5 -Compress
'''


def collect_process_information():

    if platform.system() != "Windows":
        raise RuntimeError(
            "This module must run on Windows."
        )

    process = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            POWERSHELL_SCRIPT
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=True
    )

    return json.loads(process.stdout)


def main():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    try:

        data = collect_process_information()

        report = {
            "platform": "UNKNOWN-X",
            "module": "WINDOWS_PROCESS_INTELLIGENCE",
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "collection_status": "SUCCESS",
            "total_processes": data["total_processes"],
            "processes": data["processes"]
        }

        report_path = (
            REPORT_DIR / "windows_process_report.json"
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

        print("\nUNKNOWN-X WINDOWS PROCESS INTELLIGENCE")
        print("=" * 45)

        print(
            "Total Processes:",
            data["total_processes"]
        )

        print(
            "Processes Collected:",
            len(data["processes"])
        )

        print("Collection Status: SUCCESS")

        print("Report:", report_path)

    except subprocess.CalledProcessError as error:

        print("\nPROCESS COLLECTION FAILED")
        print("PowerShell Error:", error.stderr)

    except Exception as error:

        print("\nPROCESS COLLECTION FAILED")
        print("Error:", str(error))


if __name__ == "__main__":
    main()
