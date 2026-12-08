import json
import platform
import subprocess


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

$adapters = @(
    foreach ($adapter in Get-NetAdapter) {

        $ipConfig = Get-NetIPConfiguration `
            -InterfaceIndex $adapter.InterfaceIndex `
            -ErrorAction SilentlyContinue

        $ipAddresses = @(
            Get-NetIPAddress `
                -InterfaceIndex $adapter.InterfaceIndex `
                -ErrorAction SilentlyContinue |
            Where-Object {
                $_.AddressState -ne "Invalid"
            } |
            Select-Object IPAddress, AddressFamily, PrefixLength
        )

        $dnsServers = @(
            Get-DnsClientServerAddress `
                -InterfaceIndex $adapter.InterfaceIndex `
                -ErrorAction SilentlyContinue |
            ForEach-Object {
                $_.ServerAddresses
            } |
            Where-Object { $_ }
        )

        $gateways = @()

        if ($ipConfig.IPv4DefaultGateway) {
            $gateways += $ipConfig.IPv4DefaultGateway.NextHop
        }

        if ($ipConfig.IPv6DefaultGateway) {
            $gateways += $ipConfig.IPv6DefaultGateway.NextHop
        }

        [PSCustomObject]@{
            name = $adapter.Name
            description = $adapter.InterfaceDescription
            status = [string]$adapter.Status
            mac_address = $adapter.MacAddress
            interface_index = $adapter.InterfaceIndex
            ip_addresses = $ipAddresses
            gateways = $gateways
            dns_servers = $dnsServers
        }
    }
)

$connections = @(
    Get-NetTCPConnection |
    Select-Object LocalAddress,
                  LocalPort,
                  RemoteAddress,
                  RemotePort,
                  State
)

$result = @{
    adapters = $adapters
    total_adapters = $adapters.Count
    connections = $connections
    total_connections = $connections.Count
}

$result | ConvertTo-Json -Depth 7 -Compress
'''


def collect_network_information():

    if platform.system() != "Windows":
        raise RuntimeError(
            "Network telemetry collection requires Windows."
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
            "Invalid network telemetry response."
        )

    required_keys = {
        "adapters",
        "total_adapters",
        "connections",
        "total_connections",
    }

    if not required_keys.issubset(result):
        raise ValueError(
            "Network telemetry response is missing required fields."
        )

    if not isinstance(result["adapters"], list):
        raise ValueError("Invalid adapter collection.")

    if not isinstance(result["connections"], list):
        raise ValueError("Invalid TCP connection collection.")

    return result
