import json
import platform
import subprocess


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

$processes = @(
    Get-CimInstance Win32_Process |
    Select-Object `
        Name,
        ProcessId,
        ParentProcessId,
        ExecutablePath,
        WorkingSetSize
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
            "Process telemetry collection requires Windows."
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
            "Invalid process telemetry response."
        )

    if "total_processes" not in result:
        raise ValueError("Missing total_processes field.")

    if not isinstance(result.get("processes"), list):
        raise ValueError("Invalid process collection.")

    return result
