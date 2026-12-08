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
    "Security"
)

$allEvents = @()
$warnings = @()

foreach ($logName in $logNames) {

    try {

        $events = @(
            Get-WinEvent -LogName $logName `
                -MaxEvents 100 `
                -ErrorAction Stop
        )

        foreach ($event in $events) {

            $allEvents += [PSCustomObject]@{

                log_name = $event.LogName

                event_id = $event.Id

                event_level = $event.LevelDisplayName

                source = $event.ProviderName

                timestamp = if ($event.TimeCreated) {
                    $event.TimeCreated.ToUniversalTime().ToString("o")
                } else {
                    $null
                }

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

$result = @{
    total_events = $allEvents.Count
    events = @($allEvents)
    warnings = @($warnings)
}

$result | ConvertTo-Json -Depth 6 -Compress
'''


def collect_event_logs():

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
        timeout=120,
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

    try:

        data = collect_event_logs()

        events = data.get("events") or []
        warnings = data.get("warnings") or []

        report = {
            "platform": "UNKNOWN-X",
            "module": "WINDOWS_EVENT_LOG_ANALYZER",
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "collection_status": "SUCCESS",
            "total_events": len(events),
            "events": events,
            "warnings": warnings,
            "limitations": [
                "Only the latest 100 events per selected log are collected.",
                "Security log access may require administrator permissions.",
                "Unavailable logs are recorded as warnings.",
                "Event collection does not establish malicious activity."
            ]
        }

        report_path = (
            REPORT_DIR / "windows_event_log_report.json"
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

        print("\nUNKNOWN-X WINDOWS EVENT LOG ANALYZER")
        print("=" * 48)

        print("Total Events:", len(events))
        print("Warnings:", len(warnings))

        print("\nRecent Event Summary:")

        for event in events[:10]:

            print(
                "Log:", event["log_name"],
                "| Event ID:", event["event_id"],
                "| Level:", event["event_level"],
                "| Source:", event["source"]
            )

        print("\nCollection Status: SUCCESS")
        print("Report:", report_path)

    except subprocess.CalledProcessError as error:

        print("\nEVENT LOG COLLECTION FAILED")
        print("PowerShell Error:", error.stderr)

    except Exception as error:

        print("\nEVENT LOG COLLECTION FAILED")
        print("Error:", str(error))


if __name__ == "__main__":
    main()
