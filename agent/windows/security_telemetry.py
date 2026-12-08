import json
import platform
import subprocess


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Continue"

$warnings = @()

# Windows Defender status
$defender = $null

try {
    $status = Get-MpComputerStatus -ErrorAction Stop

    $defender = @{
        service_enabled = $status.AMServiceEnabled
        antivirus_enabled = $status.AntivirusEnabled
        realtime_protection_enabled = $status.RealTimeProtectionEnabled
        behavior_monitor_enabled = $status.BehaviorMonitorEnabled
        ioav_protection_enabled = $status.IoavProtectionEnabled
        signature_last_updated = if ($status.AntivirusSignatureLastUpdated) {
            $status.AntivirusSignatureLastUpdated.ToUniversalTime().ToString("o")
        } else {
            $null
        }
    }
}
catch {
    $warnings += "DEFENDER_STATUS_UNAVAILABLE"
}

# Firewall profiles
$firewallProfiles = @()

try {
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)

    foreach ($profile in $profiles) {
        $firewallProfiles += @{
            name = [string]$profile.Name
            enabled = $profile.Enabled
            default_inbound_action = [string]$profile.DefaultInboundAction
            default_outbound_action = [string]$profile.DefaultOutboundAction
        }
    }
}
catch {
    $warnings += "FIREWALL_INFORMATION_UNAVAILABLE"
}

# Antivirus product metadata: no executable paths
$antivirusProducts = @()

try {
    $products = @(
        Get-CimInstance `
            -Namespace root/SecurityCenter2 `
            -ClassName AntivirusProduct `
            -ErrorAction Stop
    )

    foreach ($product in $products) {
        $antivirusProducts += @{
            name = [string]$product.displayName
            product_state = $product.productState
        }
    }
}
catch {
    $warnings += "ANTIVIRUS_PRODUCT_INFORMATION_UNAVAILABLE"
}

# UAC configuration
$uac = $null

try {
    $uacPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $uacData = Get-ItemProperty -LiteralPath $uacPath -ErrorAction Stop

    $uac = @{
        enable_lua = $uacData.EnableLUA
        consent_prompt_behavior_admin = $uacData.ConsentPromptBehaviorAdmin
        prompt_on_secure_desktop = $uacData.PromptOnSecureDesktop
    }
}
catch {
    $warnings += "UAC_CONFIGURATION_UNAVAILABLE"
}

# Secure Boot status
$secureBoot = $null

try {
    $secureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
}
catch {
    $warnings += "SECURE_BOOT_STATUS_UNAVAILABLE"
}

$result = @{
    defender = $defender
    firewall_profiles = @($firewallProfiles)
    antivirus_products = @($antivirusProducts)
    uac_configuration = $uac
    secure_boot_enabled = $secureBoot
    warnings = @($warnings)
}

$result | ConvertTo-Json -Depth 6 -Compress
'''


def collect_security_information():

    if platform.system() != "Windows":
        raise RuntimeError(
            "Security telemetry requires Windows."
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
            "PowerShell returned an empty security response."
        )

    result = json.loads(output)

    if not isinstance(result, dict):
        raise ValueError("Invalid security telemetry response.")

    expected_fields = {
        "defender",
        "firewall_profiles",
        "antivirus_products",
        "uac_configuration",
        "secure_boot_enabled",
        "warnings",
    }

    if not expected_fields.issubset(result):
        raise ValueError("Security telemetry fields are missing.")

    for field in ("firewall_profiles", "antivirus_products", "warnings"):
        if not isinstance(result[field], list):
            raise ValueError(
                f"Invalid security telemetry field: {field}"
            )

    for field in ("defender", "uac_configuration"):
        if result[field] is not None and not isinstance(result[field], dict):
            raise ValueError(
                f"Invalid security telemetry field: {field}"
            )

    if result["secure_boot_enabled"] is not None and not isinstance(
        result["secure_boot_enabled"], bool
    ):
        raise ValueError("Invalid Secure Boot status.")

    for profile in result["firewall_profiles"]:
        if not isinstance(profile, dict):
            raise ValueError("Invalid firewall profile record.")

    for product in result["antivirus_products"]:
        if not isinstance(product, dict):
            raise ValueError("Invalid antivirus product record.")

    for warning in result["warnings"]:
        if not isinstance(warning, str):
            raise ValueError("Invalid security warning record.")

    return result
