import hashlib
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

from datetime import datetime, timezone
from pathlib import Path


# ============================================================
# UNKNOWN-X URL REPUTATION INTELLIGENCE
# VERSION: 22.6.3
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

REPORT_DIR.mkdir(parents=True, exist_ok=True)

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/url/"

MAX_RESPONSE_SIZE = 2 * 1024 * 1024
REQUEST_TIMEOUT = 20


# ============================================================
# STATIC ANALYSIS CONFIGURATION
# ============================================================

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
}

SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "password",
    "credential",
    "account",
    "secure",
    "update",
    "banking",
    "payment",
    "confirm",
    "wallet",
    "token",
    "signin",
]

EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".jar",
    ".msi",
    ".hta",
}


# ============================================================
# UTILITY FUNCTIONS
# ============================================================

def utc_timestamp():

    return datetime.now(timezone.utc).isoformat()


def sha256_text(value):

    return hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()


def save_json_report(report, filename):

    report_path = REPORT_DIR / filename

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    with open(report_path, "rb") as file:
        report_hash = hashlib.sha256(
            file.read()
        ).hexdigest()

    checksum_path = Path(str(report_path) + ".sha256")

    with open(checksum_path, "w", encoding="utf-8") as file:
        file.write(report_hash + "\n")

    return {
        "report_path": str(report_path),
        "checksum_path": str(checksum_path),
        "sha256": report_hash,
    }


# ============================================================
# URL VALIDATION
# ============================================================

def validate_url(url):

    if not isinstance(url, str):
        raise ValueError("URL must be a string.")

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if len(url) > 10000:
        raise ValueError("URL exceeds maximum allowed length.")

    parsed = urllib.parse.urlsplit(url)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("URL hostname is missing.")

    if any(ord(character) < 32 for character in url):
        raise ValueError("URL contains invalid control characters.")

    try:
        parsed.port
    except ValueError:
        raise ValueError("URL contains an invalid port.")

    return url, parsed


# ============================================================
# STATIC URL ANALYSIS
# ============================================================

def static_url_analysis(url):

    url, parsed = validate_url(url)

    hostname = parsed.hostname.lower()

    try:
        ipaddress.ip_address(hostname)
        host_is_ip = True
    except ValueError:
        host_is_ip = False

    indicators = []

    if parsed.scheme.lower() == "http":
        indicators.append("UNENCRYPTED_HTTP")

    if hostname in SHORTENERS:
        indicators.append("URL_SHORTENER")

    if any(
        keyword in url.lower()
        for keyword in SUSPICIOUS_KEYWORDS
    ):
        indicators.append("SUSPICIOUS_KEYWORD")

    if "xn--" in hostname:
        indicators.append("PUNYCODE_HOSTNAME")

    if hostname.count("-") >= 3:
        indicators.append("MULTIPLE_HYPHENS_IN_HOSTNAME")

    if len(hostname) > 50:
        indicators.append("LONG_HOSTNAME")

    path_extension = Path(
        parsed.path.lower()
    ).suffix

    if path_extension in EXECUTABLE_EXTENSIONS:
        indicators.append("EXECUTABLE_FILE_EXTENSION")

    if "%" in parsed.path:
        indicators.append("PERCENT_ENCODED_PATH")

    if len(url) > 200:
        indicators.append("LONG_URL")

    if parsed.username or parsed.password:
        indicators.append("URL_CONTAINS_USERINFO")

    return {
        "scheme": parsed.scheme.lower(),
        "hostname": hostname,
        "port": parsed.port,
        "path": parsed.path,
        "query_present": bool(parsed.query),
        "fragment_present": bool(parsed.fragment),
        "host_is_ip_address": host_is_ip,
        "credentials_present": bool(
            parsed.username or parsed.password
        ),
        "url_length": len(url),
        "indicators": indicators,
        "indicator_count": len(indicators),
    }


# ============================================================
# URLHAUS PAYLOAD VALIDATION
# ============================================================

def normalize_payloads(payloads):

    if payloads is None:
        return []

    if not isinstance(payloads, list):
        raise ValueError("Invalid payload structure.")

    allowed_fields = [
        "firstseen",
        "filename",
        "file_type",
        "response_size",
        "response_md5",
        "response_sha256",
        "signature",
        "virustotal",
        "imphash",
        "ssdeep",
    ]

    results = []

    for payload in payloads:

        if not isinstance(payload, dict):
            raise ValueError("Invalid payload entry.")

        item = {}

        for field in allowed_fields:
            item[field] = payload.get(field)

        results.append(item)

    return results


# ============================================================
# URLHAUS BLACKLIST VALIDATION
# ============================================================

def normalize_blacklists(blacklists):

    if blacklists is None:
        return {
            "available": False,
            "data": None,
        }

    if not isinstance(blacklists, (dict, list)):
        raise ValueError("Invalid blacklist structure.")

    return {
        "available": True,
        "data": blacklists,
    }


# ============================================================
# URLHAUS RESPONSE ENRICHMENT
# ============================================================

def extract_urlhaus_details(data):

    if not isinstance(data, dict):
        raise ValueError("Invalid API response structure.")

    query_status = data.get(
        "query_status",
        "UNKNOWN"
    )

    if not isinstance(query_status, str):
        raise ValueError("Invalid query_status field.")

    if query_status == "no_results":

        return {
            "status": "COMPLETED",
            "query_status": "no_results",
            "verdict": "NOT_FOUND_IN_URLHAUS",
            "details": None,
        }

    if query_status != "ok":

        return {
            "status": "API_RESPONSE_ERROR",
            "query_status": query_status,
            "verdict": "UNKNOWN",
            "details": None,
        }

    payloads = normalize_payloads(
        data.get("payloads")
    )

    blacklists = normalize_blacklists(
        data.get("blacklists")
    )

    tags = data.get("tags")

    if tags is not None and not isinstance(tags, list):
        raise ValueError("Invalid tags structure.")

    details = {

        "database_information": {
            "id": data.get("id"),
            "urlhaus_reference": data.get(
                "urlhaus_reference"
            ),
        },

        "url_information": {
            "url": data.get("url"),
            "host": data.get("host"),
            "url_status": data.get("url_status"),
        },

        "threat_information": {
            "threat": data.get("threat"),
            "tags": tags or [],
            "reporter": data.get("reporter"),
        },

        "timeline_information": {
            "date_added": data.get("date_added"),
            "last_online": data.get("last_online"),
        },

        "abuse_information": {
            "larted": data.get("larted"),
        },

        "blacklist_information": blacklists,

        "payload_information": {
            "payload_count": len(payloads),
            "payloads": payloads,
        },
    }

    return {
        "status": "COMPLETED",
        "query_status": "ok",
        "verdict": "FOUND_IN_URLHAUS",
        "details": details,
    }


# ============================================================
# URLHAUS API LOOKUP
# ============================================================

def urlhaus_lookup(url):

    api_key = os.environ.get("URLHAUS_AUTH_KEY")

    if not api_key:

        return {
            "status": "NOT_CONFIGURED",
            "query_status": None,
            "verdict": "UNKNOWN",
            "details": None,
            "error": "URLHAUS_AUTH_KEY environment variable is missing.",
        }

    request_data = urllib.parse.urlencode({
        "url": url
    }).encode("utf-8")

    request = urllib.request.Request(
        URLHAUS_API,
        data=request_data,
        headers={
            "Auth-Key": api_key,
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "UNKNOWN-X/22.6.3",
        },
        method="POST",
    )

    try:

        with urllib.request.urlopen(
            request,
            timeout=REQUEST_TIMEOUT
        ) as response:

            raw_data = response.read(
                MAX_RESPONSE_SIZE + 1
            )

            if len(raw_data) > MAX_RESPONSE_SIZE:
                raise ValueError(
                    "URLhaus response exceeds size limit."
                )

            decoded_data = raw_data.decode("utf-8")

            api_data = json.loads(decoded_data)

        return extract_urlhaus_details(api_data)

    except urllib.error.HTTPError as error:

        return {
            "status": "HTTP_ERROR",
            "query_status": None,
            "verdict": "UNKNOWN",
            "details": None,
            "error_code": error.code,
        }

    except urllib.error.URLError as error:

        return {
            "status": "CONNECTION_ERROR",
            "query_status": None,
            "verdict": "UNKNOWN",
            "details": None,
            "error": str(error.reason),
        }

    except TimeoutError:

        return {
            "status": "TIMEOUT",
            "query_status": None,
            "verdict": "UNKNOWN",
            "details": None,
        }

    except (json.JSONDecodeError, UnicodeDecodeError):

        return {
            "status": "INVALID_RESPONSE",
            "query_status": None,
            "verdict": "UNKNOWN",
            "details": None,
        }

    except ValueError as error:

        return {
            "status": "INVALID_RESPONSE",
            "query_status": None,
            "verdict": "UNKNOWN",
            "details": None,
            "error": str(error),
        }

    except Exception as error:

        return {
            "status": "UNEXPECTED_ERROR",
            "query_status": None,
            "verdict": "UNKNOWN",
            "details": None,
            "error": str(error),
        }


# ============================================================
# RISK SCORING
# ============================================================

def calculate_risk(static_result, urlhaus_result):

    score = 0

    indicators = static_result.get(
        "indicators",
        []
    )

    weights = {
        "UNENCRYPTED_HTTP": 5,
        "URL_SHORTENER": 10,
        "SUSPICIOUS_KEYWORD": 10,
        "PUNYCODE_HOSTNAME": 20,
        "MULTIPLE_HYPHENS_IN_HOSTNAME": 10,
        "LONG_HOSTNAME": 10,
        "EXECUTABLE_FILE_EXTENSION": 20,
        "PERCENT_ENCODED_PATH": 5,
        "LONG_URL": 5,
        "URL_CONTAINS_USERINFO": 15,
    }

    for indicator in indicators:
        score += weights.get(indicator, 0)

    if urlhaus_result.get("verdict") == "FOUND_IN_URLHAUS":
        score += 50

    score = min(score, 100)

    if score >= 70:
        level = "HIGH"

    elif score >= 40:
        level = "MEDIUM"

    else:
        level = "LOW"

    return {
        "score": score,
        "risk_level": level,
        "scoring_type": "HEURISTIC",
        "is_probability": False,
    }


# ============================================================
# MAIN INVESTIGATION
# ============================================================

def investigate_url(url):

    print("\nUNKNOWN-X URL REPUTATION INTELLIGENCE")
    print("=" * 55)

    print("\n[1] STATIC URL ANALYSIS")
    print("-" * 55)

    static_result = static_url_analysis(url)

    print("Hostname:", static_result["hostname"])
    print("Scheme:", static_result["scheme"])
    print("Indicators:", static_result["indicator_count"])

    for indicator in static_result["indicators"]:
        print(" -", indicator)

    print("\n[2] URLHAUS THREAT INTELLIGENCE")
    print("-" * 55)

    urlhaus_result = urlhaus_lookup(url)

    print("API Status:", urlhaus_result["status"])
    print("Query Status:", urlhaus_result["query_status"])
    print("Verdict:", urlhaus_result["verdict"])

    print("\n[3] RISK ASSESSMENT")
    print("-" * 55)

    risk_result = calculate_risk(
        static_result,
        urlhaus_result
    )

    print("Risk Score:", risk_result["score"], "/ 100")
    print("Risk Level:", risk_result["risk_level"])

    report_id = sha256_text(url)[:16]

    report = {

        "platform": "UNKNOWN-X",

        "module": "URL_REPUTATION_INTELLIGENCE",

        "module_version": "22.6.3",

        "report_id": report_id,

        "generated_at": utc_timestamp(),

        "input": {
            "url": url,
        },

        "static_analysis": static_result,

        "urlhaus_reputation": urlhaus_result,

        "risk_assessment": risk_result,

        "limitations": [
            "The target URL was not visited.",
            "No redirect resolution was performed.",
            "No file was downloaded.",
            "No payload was executed.",
            "URLhaus absence does not prove a URL is safe.",
            "Heuristic risk score is not a probability.",
            "URLhaus results depend on available threat intelligence.",
        ],
    }

    print("\n[4] REPORT GENERATION")
    print("-" * 55)

    filename = report_id + "_url_report.json"

    saved = save_json_report(
        report,
        filename
    )

    print("Report:", saved["report_path"])
    print("Checksum:", saved["checksum_path"])
    print("SHA-256:", saved["sha256"])

    print("\n" + "=" * 55)
    print("UNKNOWN-X URL ANALYSIS COMPLETED")
    print("=" * 55)

    return report


# ============================================================
# COMMAND LINE ENTRY POINT
# ============================================================

def main():

    if len(sys.argv) != 2:

        print(
            "Usage: python core/url_reputation.py <URL>"
        )

        sys.exit(1)

    url = sys.argv[1]

    try:

        investigate_url(url)

    except ValueError as error:

        print("\nURL VALIDATION ERROR:", error)
        sys.exit(1)

    except KeyboardInterrupt:

        print("\nAnalysis interrupted by user.")
        sys.exit(1)

    except Exception as error:

        print("\nUNKNOWN-X ERROR:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
