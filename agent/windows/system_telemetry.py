import json
import platform
import subprocess


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

$os = Get-CimInstance Win32_OperatingSystem
$computer = Get-CimInstance Win32_ComputerSystem

$processors = @(
    Get-CimInstance Win32_Processor |
    Select-Object Name, NumberOfCores,
    NumberOfLogicalProcessors, MaxClockSpeed
)

$totalMemory = [int64]$os.TotalVisibleMemorySize * 1024
$freeMemory = [int64]$os.FreePhysicalMemory * 1024
$usedMemory = $totalMemory - $freeMemory

$usagePercent = 0

if ($totalMemory -gt 0) {
    $usagePercent = [math]::Round(
        ($usedMemory / $totalMemory) * 100, 2
    )
}

$memory = @{
    total_bytes = $totalMemory
    free_bytes = $freeMemory
    used_bytes = $usedMemory
    usage_percent = $usagePercent
}

$disks = @(
    Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
    Select-Object DeviceID, FileSystem, Size, FreeSpace
)

$result = [PSCustomObject]@{
    operating_system = @{
        name = $os.Caption
        version = $os.Version
        build = $os.BuildNumber
        architecture = $os.OSArchitecture
    }

    computer = @{
        hostname = $computer.Name
    }

    memory = $memory
    processors = $processors
    disks = $disks
}

$result | ConvertTo-Json -Depth 5 -Compress
'''


def collect_system_information():

    if platform.system() != "Windows":
        raise RuntimeError(
            "System telemetry collection requires Windows."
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
        timeout=60,
        check=True,
    )

    result = json.loads(process.stdout)

    if not isinstance(result, dict):
        raise ValueError(
            "Invalid system telemetry response."
        )

    return result
