import json
import platform
import subprocess

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
REPORT_DIR = BASE_DIR / "reports"


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Continue"

$warnings = @()

# Windows Defender Status
$defender = $null

try {

    $defender = Get-MpComputerStatus -ErrorAction Stop |
    Select-Object `
        AMServiceEnabled,
        AntivirusEnabled,
        RealTimeProtectionEnabled,
        BehaviorMonitorEnabled,
        IoavProtectionEnabled,
        AntivirusSignatureLastUpdated,
        QuickScanAge,
        FullScanAge

}
catch {
    $warnings += "Windows Defender status unavailable."
}

# Firewall Profiles
$firewallProfiles = @()

try {

    $firewallProfiles = @(
        Get-NetFirewallProfile -ErrorAction Stop |
        Select-Object Name, Enabled, DefaultInboundAction,
        DefaultOutboundAction
    )

}
catch {
    $warnings += "Firewall profile information unavailable."
}

# Antivirus Products
$antivirusProducts = @()

try {

    $antivirusProducts = @(
        Get-CimInstance `
            -Namespace root/SecurityCenter2 `
            -ClassName AntivirusProduct `
            -ErrorAction Stop |
        Select-Object displayName, productState, pathToSignedProductExe
    )

}
catch {
    $warnings += "Antivirus product information unavailable."
}

# UAC Configuration
$uac = $null

try {

    $uacPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

    $uacData = Get-ItemProperty -Path $uacPath -ErrorAction Stop

    $uac = @{
        EnableLUA = $uacData.EnableLUA
        ConsentPromptBehaviorAdmin = $uacData.ConsentPromptBehaviorAdmin
        PromptOnSecureDesktop = $uacData.PromptOnSecureDesktop
    }

}
catch {
    $warnings += "UAC configuration unavailable."
}

# Secure Boot Status
$secureBoot = $null

try {

    $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop

}
catch {
    $warnings += "Secure Boot status unavailable or unsupported."
}

# Operating System Information
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue

$osInfo = $null

if ($os) {

    $osInfo = @{
        name = $os.Caption
        version = $os.Version
        build = $os.BuildNumber
    }

}

# Final Security Report
$result = @{
    operating_system = $osInfo
    defender = $defender
    firewall_profiles = $firewallProfiles
    antivirus_products = $antivirusProducts
    uac_configuration = $uac
    secure_boot_enabled = $secureBoot
    warnings = $warnings
}

$result | ConvertTo-Json -Depth 6 -Compress
'''


def collect_security_information():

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

        data = collect_security_information()

        report = {
            "platform": "UNKNOWN-X",
            "module": "WINDOWS_SECURITY_ANALYSIS",
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "collection_status": "SUCCESS",
            "security_information": data,
            "limitations": [
                "Some security information requires administrator permissions.",
                "Unavailable information is not automatically considered insecure.",
                "This report is a configuration snapshot, not a malware verdict."
            ]
        }

        report_path = (
            REPORT_DIR / "windows_security_report.json"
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

        print("\nUNKNOWN-X WINDOWS SECURITY ANALYSIS")
        print("=" * 48)

        print(
            "Operating System:",
            (data.get("operating_system") or {}).get("name", "Unknown")
        )

        defender = data.get("defender") or {}

        print(
            "Antivirus Enabled:",
            defender.get("AntivirusEnabled", "Unavailable")
        )

        print(
            "Real-Time Protection:",
            defender.get("RealTimeProtectionEnabled", "Unavailable")
        )

        print(
            "Firewall Profiles:",
            len(data.get("firewall_profiles") or [])
        )

        print(
            "Antivirus Products:",
            len(data.get("antivirus_products") or [])
        )

        print(
            "Secure Boot:",
            data.get("secure_boot_enabled", "Unavailable")
        )

        print(
            "Warnings:",
            len(data.get("warnings") or [])
        )

        print("\nCollection Status: SUCCESS")
        print("Report:", report_path)

    except subprocess.CalledProcessError as error:

        print("\nSECURITY ANALYSIS FAILED")
        print("PowerShell Error:", error.stderr)

    except Exception as error:

        print("\nSECURITY ANALYSIS FAILED")
        print("Error:", str(error))


if __name__ == "__main__":
    main()
