import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
REPORT_DIR = BASE_DIR / "reports"


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

# Operating System
$os = Get-CimInstance Win32_OperatingSystem

# Computer Information
$computer = Get-CimInstance Win32_ComputerSystem

# CPU Information
$processors = @(
    Get-CimInstance Win32_Processor |
    Select-Object Name, NumberOfCores,
    NumberOfLogicalProcessors, MaxClockSpeed
)

# RAM Intelligence
$totalMemory = [int64]$os.TotalVisibleMemorySize * 1024
$freeMemory = [int64]$os.FreePhysicalMemory * 1024
$usedMemory = $totalMemory - $freeMemory

$memory = @{
    total_bytes = $totalMemory
    free_bytes = $freeMemory
    used_bytes = $usedMemory
    usage_percent = [math]::Round(
        ($usedMemory / $totalMemory) * 100, 2
    )
}

# Disk Information
$disks = @(
    Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
    Select-Object DeviceID, FileSystem, Size, FreeSpace
)

# Network Adapter Information
$adapters = @(
    Get-CimInstance Win32_NetworkAdapterConfiguration |
    Where-Object { $_.IPEnabled } |
    Select-Object Description, MACAddress,
    IPAddress, IPSubnet, DefaultIPGateway
)

# Final System Report
$result = [PSCustomObject]@{

    operating_system = @{
        name = $os.Caption
        version = $os.Version
        build = $os.BuildNumber
        architecture = $os.OSArchitecture
    }

    computer = @{
        hostname = $computer.Name
        manufacturer = $computer.Manufacturer
        model = $computer.Model
        total_physical_memory = $computer.TotalPhysicalMemory
    }

    memory = $memory

    processors = $processors

    disks = $disks

    network_adapters = $adapters
}

$result | ConvertTo-Json -Depth 6 -Compress
'''


def collect_windows_information():

    if platform.system() != "Windows":
        raise RuntimeError(
            "This collector must run on Windows."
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

        system_info = collect_windows_information()

        hostname = system_info["computer"]["hostname"]

        report = {
            "platform": "UNKNOWN-X",
            "module": "WINDOWS_SYSTEM_INTELLIGENCE",
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "collection_status": "SUCCESS",
            "system_information": system_info
        }

        report_path = REPORT_DIR / (
            f"windows_system_{hostname}.json"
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

        memory = system_info["memory"]

        print("\nUNKNOWN-X WINDOWS SYSTEM INTELLIGENCE")
        print("=" * 45)

        print(
            "Hostname:",
            hostname
        )

        print(
            "Operating System:",
            system_info["operating_system"]["name"]
        )

        print(
            "OS Version:",
            system_info["operating_system"]["version"]
        )

        print(
            "OS Build:",
            system_info["operating_system"]["build"]
        )

        print(
            "CPU Count:",
            len(system_info["processors"])
        )

        print(
            "Total RAM (GB):",
            round(memory["total_bytes"] / (1024 ** 3), 2)
        )

        print(
            "Used RAM (%):",
            memory["usage_percent"]
        )

        print(
            "Disk Count:",
            len(system_info["disks"])
        )

        print(
            "Network Adapters:",
            len(system_info["network_adapters"])
        )

        print("\nCollection Status: SUCCESS")
        print("Report:", report_path)

    except subprocess.CalledProcessError as error:

        print("\nWINDOWS COLLECTION FAILED")
        print("PowerShell Error:", error.stderr)

    except Exception as error:

        print("\nWINDOWS COLLECTION FAILED")
        print("Error:", str(error))


if __name__ == "__main__":
    main()
