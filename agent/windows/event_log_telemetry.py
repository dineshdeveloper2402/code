import json
import platform
import subprocess


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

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
                record_id = $event.RecordId
            }
        }
    }
    catch {
        $warnings += [PSCustomObject]@{
            log_name = $logName
            status = "UNAVAILABLE"
        }
    }
}

$result = @{
    total_events = $allEvents.Count
    events = @($allEvents)
    warnings = @($warnings)
}

$result | ConvertTo-Json -Depth 5 -Compress
'''


def collect_event_logs():

    if platform.system() != "Windows":
        raise RuntimeError(
            "Event log telemetry requires Windows."
        )

    process = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            POWERSHELL_SCRIPT,
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )

    output = process.stdout.strip()

    if not output:
        raise RuntimeError(
            "PowerShell returned an empty response."
        )

    result = json.loads(output)

    if not isinstance(result, dict):
        raise ValueError(
            "Invalid event log telemetry response."
        )

    if not isinstance(result.get("events"), list):
        raise ValueError("Invalid event collection.")

    if not isinstance(result.get("warnings"), list):
        raise ValueError("Invalid event warning collection.")

    if result.get("total_events") != len(result["events"]):
        raise ValueError("Event count mismatch.")

    return result
