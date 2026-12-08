"""Owner-authorized Windows Certificate Store mTLS transport."""

import os
import re
import subprocess


MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
ACCEPTED_STATUS_CODES = {200, 201, 202}


class WindowsCertificateTransportError(RuntimeError):
    """Raised when Windows Certificate Store transport fails."""


POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

try {
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.SecurityProtocolType]::Tls12

    $url = $env:UNKNOWNX_RECEIVER_URL
    $thumbprint = $env:UNKNOWNX_CLIENT_THUMBPRINT
    $inputStream = [Console]::OpenStandardInput()
    $memory = New-Object System.IO.MemoryStream
    $inputStream.CopyTo($memory)
    $bytes = $memory.ToArray()

    $cert = Get-Item "Cert:\CurrentUser\My\$thumbprint"

    if (-not $cert.HasPrivateKey) {
        throw "Client private key unavailable."
    }


    $request = [Net.HttpWebRequest]::Create($url)
    $request.Method = "POST"
    $request.ContentType = "application/json"
    $request.Accept = "application/json"
    $request.AllowAutoRedirect = $false
    $request.Timeout = 15000
    $request.ReadWriteTimeout = 15000
    $request.ClientCertificates.Add($cert) | Out-Null
    $request.ContentLength = $bytes.Length

    $stream = $request.GetRequestStream()
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Dispose()

    try {
        $response = $request.GetResponse()
        $status = [int]$response.StatusCode
        $response.Close()
    }
    catch [Net.WebException] {
        if ($_.Exception.Response) {
            $status = [int]$_.Exception.Response.StatusCode
            $_.Exception.Response.Close()
        }
        else {
            throw
        }
    }

    [Console]::Out.Write($status)
}
catch {
    $errorType = $_.Exception.GetType().FullName
    $hresult = ('0x{0:X8}' -f ($_.Exception.HResult -band 0xffffffff))
    [Console]::Error.WriteLine(
        "WINDOWS_TLS_TRANSPORT_FAILED: type=$errorType hresult=$hresult"
    )
    exit 2
}
'''


def send_with_windows_certificate_store(
    receiver_url,
    payload,
    thumbprint,
    timeout=20,
):
    if os.name != "nt":
        raise WindowsCertificateTransportError(
            "Windows Certificate Store is available only on Windows."
        )

    if not re.fullmatch(r"[A-Fa-f0-9]{40}", str(thumbprint)):
        raise WindowsCertificateTransportError(
            "Invalid client certificate thumbprint."
        )

    if (
        not isinstance(payload, bytes)
        or not payload
        or len(payload) > MAX_PAYLOAD_BYTES
    ):
        raise WindowsCertificateTransportError(
            "Invalid telemetry payload."
        )

    environment = os.environ.copy()
    environment["UNKNOWNX_RECEIVER_URL"] = receiver_url
    environment["UNKNOWNX_CLIENT_THUMBPRINT"] = thumbprint.upper()

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                POWERSHELL_SCRIPT,
            ],
            input=payload,
            capture_output=True,
            timeout=timeout,
            env=environment,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WindowsCertificateTransportError(
            "Windows TLS transport could not execute."
        ) from exc

    if result.returncode != 0:
        diagnostic = result.stderr.decode(
            "utf-8", errors="replace"
        ).strip()
        diagnostic = diagnostic[:500] or "No diagnostic details available."
        raise WindowsCertificateTransportError(
            f"Windows TLS transport failed: {diagnostic}"
        )

    try:
        status = int(result.stdout.decode("ascii").strip())
    except (ValueError, UnicodeDecodeError) as exc:
        raise WindowsCertificateTransportError(
            "Invalid Windows transport response."
        ) from exc

    if status not in ACCEPTED_STATUS_CODES:
        raise WindowsCertificateTransportError(
            "Receiver rejected telemetry."
        )

    return status
