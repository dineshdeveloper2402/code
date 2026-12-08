import json
import platform
import subprocess


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Continue"

$entries = @()
$warnings = @()

# Registry Run and RunOnce: collect value names only.
$registryPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)

foreach ($registryPath in $registryPaths) {
    try {
        if (Test-Path -LiteralPath $registryPath) {
            $key = Get-Item -LiteralPath $registryPath -ErrorAction Stop

            foreach ($valueName in $key.GetValueNames()) {
                $entries += [PSCustomObject]@{
                    category = "REGISTRY_RUN"
                    location = $registryPath
                    name = $valueName
                    status = $null
                }
            }
        }
    }
    catch {
        $warnings += [PSCustomObject]@{
            category = "REGISTRY_RUN"
            status = "UNAVAILABLE"
        }
    }
}

# Startup folders: collect filenames only.
$startupPaths = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
)

foreach ($startupPath in $startupPaths) {
    try {
        if (Test-Path -LiteralPath $startupPath) {
            $files = @(
                Get-ChildItem -LiteralPath $startupPath `
                    -File -ErrorAction Stop
            )

            foreach ($file in $files) {
                $entries += [PSCustomObject]@{
                    category = "STARTUP_FOLDER"
                    location = $startupPath
                    name = $file.Name
                    status = $null
                }
            }
        }
    }
    catch {
        $warnings += [PSCustomObject]@{
            category = "STARTUP_FOLDER"
            status = "UNAVAILABLE"
        }
    }
}

# Scheduled tasks: metadata only; no action arguments.
try {
    $tasks = @(Get-ScheduledTask -ErrorAction Stop)

    foreach ($task in $tasks) {
        $entries += [PSCustomObject]@{
            category = "SCHEDULED_TASK"
            location = $task.TaskPath
            name = $task.TaskName
            status = [string]$task.State
        }
    }
}
catch {
    $warnings += [PSCustomObject]@{
        category = "SCHEDULED_TASK"
        status = "UNAVAILABLE"
    }
}

# Windows services: metadata only; no executable paths or arguments.
try {
    $services = @(
        Get-CimInstance Win32_Service -ErrorAction Stop
    )

    foreach ($service in $services) {
        $entries += [PSCustomObject]@{
            category = "WINDOWS_SERVICE"
            location = [string]$service.StartMode
            name = $service.Name
            status = [string]$service.State
        }
    }
}
catch {
    $warnings += [PSCustomObject]@{
        category = "WINDOWS_SERVICE"
        status = "UNAVAILABLE"
    }
}

$result = @{
    total_entries = $entries.Count
    entries = @($entries)
    warnings = @($warnings)
}

$result | ConvertTo-Json -Depth 5 -Compress
'''


def collect_persistence_information():

    if platform.system() != "Windows":
        raise RuntimeError(
            "Persistence telemetry requires Windows."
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
            "PowerShell returned an empty persistence response."
        )

    result = json.loads(output)

    if not isinstance(result, dict):
        raise ValueError("Invalid persistence telemetry response.")

    entries = result.get("entries")
    warnings = result.get("warnings")

    if not isinstance(entries, list):
        raise ValueError("Invalid persistence entry collection.")

    if not isinstance(warnings, list):
        raise ValueError("Invalid persistence warning collection.")

    if result.get("total_entries") != len(entries):
        raise ValueError("Persistence entry count mismatch.")

    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Invalid persistence entry record.")

    for warning in warnings:
        if not isinstance(warning, dict):
            raise ValueError("Invalid persistence warning record.")

    return result
