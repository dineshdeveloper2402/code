import json
import platform
import subprocess


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

$registryPaths = @(
    "HKLM:\SYSTEM\CurrentControlSet\Enum\USB",
    "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR"
)

$devices = @()

foreach ($registryPath in $registryPaths) {

    if (-not (Test-Path -LiteralPath $registryPath)) {
        continue
    }

    $deviceClasses = @(
        Get-ChildItem -LiteralPath $registryPath `
            -ErrorAction SilentlyContinue
    )

    foreach ($deviceClass in $deviceClasses) {

        $instances = @(
            Get-ChildItem -LiteralPath $deviceClass.PSPath `
                -ErrorAction SilentlyContinue
        )

        foreach ($instance in $instances) {

            $properties = Get-ItemProperty `
                -LiteralPath $instance.PSPath `
                -ErrorAction SilentlyContinue

            $category = if ($registryPath -like "*USBSTOR") {
                "USBSTOR"
            } else {
                "USB"
            }

            $devices += [PSCustomObject]@{
                registry_category = $category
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

$result = @{
    total_devices = $devices.Count
    devices = @($devices)
}

$result | ConvertTo-Json -Depth 5 -Compress
'''


def collect_usb_information():

    if platform.system() != "Windows":
        raise RuntimeError(
            "USB telemetry requires Windows."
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
            "PowerShell returned an empty USB telemetry response."
        )

    result = json.loads(output)

    if not isinstance(result, dict):
        raise ValueError("Invalid USB telemetry response.")

    devices = result.get("devices")

    if not isinstance(devices, list):
        raise ValueError("Invalid USB device collection.")

    if result.get("total_devices") != len(devices):
        raise ValueError("USB device count mismatch.")

    for device in devices:
        if not isinstance(device, dict):
            raise ValueError("Invalid USB device record.")

    return result
