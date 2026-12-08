import json
import platform
import subprocess

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
REPORT_DIR = BASE_DIR / "reports"


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Continue"

$entries = @()
$warnings = @()

# Registry Run and RunOnce locations
$registryPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)

foreach ($registryPath in $registryPaths) {

    if (Test-Path $registryPath) {

        try {
            $properties = Get-ItemProperty -Path $registryPath

            foreach ($property in $properties.PSObject.Properties) {

                if ($property.Name -notlike "PS*") {

                    $entries += [PSCustomObject]@{
                        category = "REGISTRY_RUN"
                        location = $registryPath
                        name = $property.Name
                        command = [string]$property.Value
                    }
                }
            }
        }
        catch {
            $warnings += "Registry read failed: $registryPath"
        }
    }
}

# Startup folder entries
$startupPaths = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
)

foreach ($startupPath in $startupPaths) {

    if (Test-Path $startupPath) {

        Get-ChildItem -Path $startupPath -File -ErrorAction SilentlyContinue |
        ForEach-Object {

            $entries += [PSCustomObject]@{
                category = "STARTUP_FOLDER"
                location = $startupPath
                name = $_.Name
                command = $_.FullName
            }
        }
    }
}

# Scheduled tasks - read-only metadata
try {

    $tasks = @(
        Get-ScheduledTask -ErrorAction Stop
    )

    foreach ($task in $tasks) {

        $taskActions = @(
            $task.Actions | ForEach-Object {
                "$($_.Execute) $($_.Arguments)".Trim()
            }
        )

        $entries += [PSCustomObject]@{
            category = "SCHEDULED_TASK"
            location = $task.TaskPath
            name = $task.TaskName
            command = ($taskActions -join " | ")
        }
    }
}
catch {
    $warnings += "Scheduled task enumeration was incomplete."
}

# Windows service metadata - read-only
try {

    $services = @(
        Get-CimInstance Win32_Service -ErrorAction Stop
    )

    foreach ($service in $services) {

        $entries += [PSCustomObject]@{
            category = "WINDOWS_SERVICE"
            location = $service.StartMode
            name = $service.Name
            command = $service.PathName
        }
    }
}
catch {
    $warnings += "Windows service enumeration was incomplete."
}

$result = @{
    total_entries = $entries.Count
    entries = $entries
    warnings = $warnings
}

$result | ConvertTo-Json -Depth 6 -Compress
'''


def collect_persistence_information():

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
        timeout=180,
        check=True
    )

    return json.loads(process.stdout)


def main():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    try:

        data = collect_persistence_information()

        report = {
            "platform": "UNKNOWN-X",
            "module": "WINDOWS_PERSISTENCE_AUDIT",
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "collection_status": "SUCCESS",
            "total_entries": data["total_entries"],
            "entries": data["entries"],
            "warnings": data["warnings"],
            "limitations": [
                "This module performs read-only configuration enumeration.",
                "An entry is not automatically malicious.",
                "Some locations may require elevated permissions.",
                "Only selected persistence locations are inspected."
            ]
        }

        report_path = (
            REPORT_DIR / "windows_persistence_report.json"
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

        print("\nUNKNOWN-X WINDOWS PERSISTENCE AUDIT")
        print("=" * 48)

        print(
            "Total Entries:",
            data["total_entries"]
        )

        print("\nCategory Summary:")

        categories = {}

        for entry in data["entries"]:
            category = entry["category"]

            categories[category] = (
                categories.get(category, 0) + 1
            )

        for category, count in categories.items():
            print(category, ":", count)

        print("\nWarnings:", len(data["warnings"]))
        print("Collection Status: SUCCESS")
        print("Report:", report_path)

    except subprocess.CalledProcessError as error:

        print("\nPERSISTENCE AUDIT FAILED")
        print("PowerShell Error:", error.stderr)

    except Exception as error:

        print("\nPERSISTENCE AUDIT FAILED")
        print("Error:", str(error))


if __name__ == "__main__":
    main()
