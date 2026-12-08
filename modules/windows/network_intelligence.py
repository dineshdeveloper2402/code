import json
import platform
import subprocess

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
REPORT_DIR = BASE_DIR / "reports"


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

# Collect TCP connection information
$connections = @(
    Get-NetTCPConnection |
    Select-Object `
        LocalAddress,
        LocalPort,
        RemoteAddress,
        RemotePort,
        State,
        OwningProcess
)

# Collect process information for PID correlation
$processes = @{}

Get-CimInstance Win32_Process | ForEach-Object {
    $processes[[string]$_.ProcessId] = $_.Name
}

# Add process names to connection records
$networkData = @(
    foreach ($connection in $connections) {

        $processId = [string]$connection.OwningProcess

        $processName = "Unknown"

        if ($processes.ContainsKey($processId)) {
            $processName = $processes[$processId]
        }

        [PSCustomObject]@{
            protocol = "TCP"
            local_address = $connection.LocalAddress
            local_port = $connection.LocalPort
            remote_address = $connection.RemoteAddress
            remote_port = $connection.RemotePort
            connection_state = [string]$connection.State
            process_id = $connection.OwningProcess
            process_name = $processName
        }
    }
)

$result = @{
    total_connections = $networkData.Count
    connections = $networkData
}

$result | ConvertTo-Json -Depth 5 -Compress
'''


def collect_network_information():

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

        data = collect_network_information()

        report = {
            "platform": "UNKNOWN-X",
            "module": "WINDOWS_NETWORK_INTELLIGENCE",
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "collection_status": "SUCCESS",
            "protocol": "TCP",
            "total_connections": data["total_connections"],
            "connections": data["connections"]
        }

        report_path = (
            REPORT_DIR / "windows_network_report.json"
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

        print("\nUNKNOWN-X WINDOWS NETWORK INTELLIGENCE")
        print("=" * 48)

        print(
            "Total TCP Connections:",
            data["total_connections"]
        )

        print(
            "Connections Collected:",
            len(data["connections"])
        )

        print("\nConnection Summary:")

        for connection in data["connections"][:10]:

            print(
                connection["local_address"],
                ":",
                connection["local_port"],
                "->",
                connection["remote_address"],
                ":",
                connection["remote_port"],
                "|",
                connection["connection_state"],
                "|",
                connection["process_name"]
            )

        print("\nCollection Status: SUCCESS")
        print("Report:", report_path)

    except subprocess.CalledProcessError as error:

        print("\nNETWORK COLLECTION FAILED")
        print("PowerShell Error:", error.stderr)

    except Exception as error:

        print("\nNETWORK COLLECTION FAILED")
        print("Error:", str(error))


if __name__ == "__main__":
    main()
