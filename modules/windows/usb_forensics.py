import json
import platform
import subprocess

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
REPORT_DIR = BASE_DIR / "reports"


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

$registryPaths = @(
    "HKLM:\SYSTEM\CurrentControlSet\Enum\USB",
    "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR"
)

$devices = @()

foreach ($registryPath in $registryPaths) {

    if (Test-Path $registryPath) {

        $deviceClasses = Get-ChildItem `
            -Path $registryPath `
            -ErrorAction SilentlyContinue

        foreach ($deviceClass in $deviceClasses) {

            $instances = Get-ChildItem `
                -Path $deviceClass.PSPath `
                -ErrorAction SilentlyContinue

            foreach ($instance in $instances) {

                $properties = Get-ItemProperty `
                    -Path $instance.PSPath `
                    -ErrorAction SilentlyContinue

                $devices += [PSCustomObject]@{

                    registry_category = $registryPath

                    device_class = $deviceClass.PSChildName

                    instance_id = $instance.PSChildName

                    friendly_name = $properties.FriendlyName

                    manufacturer = $properties.Mfg

                    description = $properties.DeviceDesc

                    service = $properties.Service
                }
            }
        }
    }
}

$result = @{
    total_devices = $devices.Count
    devices = $devices
}

$result | ConvertTo-Json -Depth 5 -Compress
'''


def collect_usb_information():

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

    return json.loads(process.stdout)


def main():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    try:

        data = collect_usb_information()

        report = {
            "platform": "UNKNOWN-X",
            "module": "WINDOWS_USB_FORENSICS",
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "collection_status": "SUCCESS",
            "total_devices": data["total_devices"],
            "devices": data["devices"],
            "limitations": [
                "Registry records do not prove exact USB connection times.",
                "Removed or deleted device records may be unavailable.",
                "Actual Windows execution and permissions must be tested."
            ]
        }

        report_path = (
            REPORT_DIR / "windows_usb_forensics_report.json"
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

        print("\nUNKNOWN-X WINDOWS USB FORENSICS")
        print("=" * 45)

        print(
            "Total USB Records:",
            data["total_devices"]
        )

        print("\nUSB Device Summary:")

        for device in data["devices"][:10]:

            print(
                "Device:",
                device["friendly_name"] or device["description"],
                "| Instance ID:",
                device["instance_id"],
                "| Manufacturer:",
                device["manufacturer"]
            )

        print("\nCollection Status: SUCCESS")
        print("Report:", report_path)

    except subprocess.CalledProcessError as error:

        print("\nUSB FORENSICS COLLECTION FAILED")
        print("PowerShell Error:", error.stderr)

    except Exception as error:

        print("\nUSB FORENSICS COLLECTION FAILED")
        print("Error:", str(error))


if __name__ == "__main__":
    main()
