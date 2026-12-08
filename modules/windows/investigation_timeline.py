import json
import platform
import subprocess

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
REPORT_DIR = BASE_DIR / "reports"


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Continue"

$logNames = @(
    "System",
    "Application",
    "Security",
    "Microsoft-Windows-Kernel-PnP/Configuration",
    "Microsoft-Windows-DriverFrameworks-UserMode/Operational"
)

$timeline = @()
$warnings = @()

foreach ($logName in $logNames) {

    try {

        $events = @(
            Get-WinEvent -LogName $logName `
                -MaxEvents 100 `
                -ErrorAction Stop
        )

        foreach ($event in $events) {

            $category = "GENERAL_EVENT"

            # Process creation event
            if ($event.Id -eq 4688) {
                $category = "PROCESS_CREATION"
            }

            # USB / Plug and Play related events
            if (
                $event.ProviderName -match "Kernel-PnP|DriverFrameworks|USB"
            ) {
                $category = "DEVICE_ACTIVITY"
            }

            $timeline += [PSCustomObject]@{
                timestamp_utc = if ($event.TimeCreated) {
                    $event.TimeCreated.ToUniversalTime().ToString("o")
                } else {
                    $null
                }

                log_name = $logName

                event_id = $event.Id

                category = $category

                level = $event.LevelDisplayName

                source = $event.ProviderName

                machine_name = $event.MachineName

                message = $event.Message
            }
        }
    }
    catch {

        $warnings += [PSCustomObject]@{
            log_name = $logName
            warning = $_.Exception.Message
        }
    }
}

# Sort events chronologically
$sortedTimeline = @(
    $timeline |
    Sort-Object {
        if ($_.timestamp_utc) {
            [datetime]$_.timestamp_utc
        }
    }
)

$result = @{
    total_events = $sortedTimeline.Count
    timeline = $sortedTimeline
    warnings = $warnings
}

$result | ConvertTo-Json -Depth 6 -Compress
'''


def collect_windows_timeline():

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

    output = process.stdout.strip()

    if not output:
        raise RuntimeError(
            "PowerShell returned an empty response."
        )

    return json.loads(output)


def main():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print("\nUNKNOWN-X WINDOWS INVESTIGATION TIMELINE")
    print("=" * 50)

    try:

        data = collect_windows_timeline()

        timeline = data.get("timeline") or []

        warnings = data.get("warnings") or []

        report = {
            "platform": "UNKNOWN-X",
            "module": "WINDOWS_INVESTIGATION_TIMELINE",
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "collection_status": "SUCCESS",
            "total_events": len(timeline),
            "timeline": timeline,
            "warnings": warnings,
            "limitations": [
                "Only selected Windows Event Logs are examined.",
                "Unavailable or disabled logs may produce warnings.",
                "Process creation events require suitable audit configuration.",
                "USB activity depends on available Plug and Play event records.",
                "Event logs may be incomplete or modified.",
                "This module does not establish that an event is malicious."
            ]
        }

        report_path = (
            REPORT_DIR / "windows_investigation_timeline.json"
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

        print("Total Events:", len(timeline))

        print("\nEvent Category Summary:")

        categories = {}

        for event in timeline:

            category = event["category"]

            categories[category] = (
                categories.get(category, 0) + 1
            )

        for category, count in categories.items():

            print(category, ":", count)

        print("\nRecent Timeline Events:")

        for event in timeline[-10:]:

            print(
                event["timestamp_utc"],
                "|",
                event["category"],
                "| Event ID:",
                event["event_id"],
                "|",
                event["source"]
            )

        print("\nWarnings:", len(warnings))

        print("Collection Status: SUCCESS")

        print("Report:", report_path)

    except subprocess.CalledProcessError as error:

        print("\nTIMELINE COLLECTION FAILED")
        print("PowerShell Error:", error.stderr)

    except Exception as error:

        print("\nTIMELINE COLLECTION FAILED")
        print("Error:", str(error))


if __name__ == "__main__":
    main()
