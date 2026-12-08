import json
import sys
import hashlib
import urllib.request
import urllib.error
import ipaddress

from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import quote


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

REPORT_DIR.mkdir(parents=True, exist_ok=True)

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"


def fetch_json(url):

    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": "UNKNOWN-X-Domain-Intelligence/1.0"
        }
    )

    with urllib.request.urlopen(request, timeout=25) as response:

        return json.loads(
            response.read().decode("utf-8")
        )


def validate_domain(domain):

    domain = domain.strip().rstrip(".")

    if not domain:
        raise ValueError("Domain cannot be empty.")

    try:
        domain = domain.encode("idna").decode("ascii").lower()

    except UnicodeError:
        raise ValueError("Invalid internationalized domain.")

    if len(domain) > 253:
        raise ValueError("Domain name is too long.")

    try:
        ipaddress.ip_address(domain)

    except ValueError:
        pass

    else:
        raise ValueError("Please enter a domain, not an IP address.")

    labels = domain.split(".")

    if len(labels) < 2:
        raise ValueError("Enter a fully qualified domain name.")

    for label in labels:

        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(
                char.isalnum() or char == "-"
                for char in label
            )
        ):
            raise ValueError("Invalid domain format.")

    return domain


def find_rdap_server(domain):

    bootstrap = fetch_json(BOOTSTRAP_URL)

    matching_servers = []

    for service in bootstrap.get("services", []):

        if len(service) < 2:
            continue

        tlds = service[0]
        servers = service[1]

        for tld in tlds:

            tld = tld.lower().strip(".")

            if domain == tld or domain.endswith("." + tld):

                matching_servers.append(
                    (len(tld.split(".")), servers)
                )

    if not matching_servers:
        raise RuntimeError(
            "No authoritative RDAP server found for this domain."
        )

    matching_servers.sort(
        key=lambda item: item[0],
        reverse=True
    )

    servers = matching_servers[0][1]

    if not servers:
        raise RuntimeError("RDAP server list is empty.")

    return servers[0].rstrip("/")


def extract_events(data):

    events = []

    for event in data.get("events", []):

        if not isinstance(event, dict):
            continue

        events.append({
            "event_action": event.get("eventAction"),
            "event_date": event.get("eventDate")
        })

    return events


def get_event_date(events, action):

    for event in events:

        if event.get("event_action") == action:
            return event.get("event_date")

    return None


def extract_nameservers(data):

    nameservers = []

    for server in data.get("nameservers", []):

        if not isinstance(server, dict):
            continue

        nameservers.append({
            "name": server.get("ldhName"),
            "unicode_name": server.get("unicodeName")
        })

    return nameservers


def extract_registrar(data):

    registrars = []

    for entity in data.get("entities", []):

        if not isinstance(entity, dict):
            continue

        roles = entity.get("roles", [])

        if "registrar" in roles:

            registrars.append({
                "handle": entity.get("handle"),
                "roles": roles,
                "object_class_name": entity.get("objectClassName")
            })

    return registrars


def extract_entity_roles(data):

    entities = []

    for entity in data.get("entities", []):

        if not isinstance(entity, dict):
            continue

        entities.append({
            "handle": entity.get("handle"),
            "roles": entity.get("roles", []),
            "object_class_name": entity.get("objectClassName")
        })

    return entities


def extract_notices(data):

    notices = []

    for notice in data.get("notices", []):

        if not isinstance(notice, dict):
            notices.append({
                "title": None,
                "description": [str(notice)]
            })
            continue

        descriptions = []

        raw_description = notice.get("description", [])

        if isinstance(raw_description, str):
            raw_description = [raw_description]

        if not isinstance(raw_description, list):
            raw_description = [str(raw_description)]

        for item in raw_description:

            if isinstance(item, str):
                descriptions.append(item)

            elif isinstance(item, dict):
                descriptions.append(
                    item.get("description", str(item))
                )

            else:
                descriptions.append(str(item))

        notices.append({
            "title": notice.get("title"),
            "description": descriptions
        })

    return notices


def extract_remarks(data):

    remarks = []

    for remark in data.get("remarks", []):

        if not isinstance(remark, dict):
            remarks.append({
                "title": None,
                "description": [str(remark)]
            })
            continue

        descriptions = []

        raw_description = remark.get("description", [])

        if isinstance(raw_description, str):
            raw_description = [raw_description]

        if not isinstance(raw_description, list):
            raw_description = [str(raw_description)]

        for item in raw_description:

            if isinstance(item, str):
                descriptions.append(item)

            elif isinstance(item, dict):
                descriptions.append(
                    item.get("description", str(item))
                )

            else:
                descriptions.append(str(item))

        remarks.append({
            "title": remark.get("title"),
            "description": descriptions
        })

    return remarks


def analyze_domain(domain):

    domain = validate_domain(domain)

    print("\nFinding authoritative RDAP server...")

    rdap_server = find_rdap_server(domain)

    rdap_url = (
        f"{rdap_server}/domain/{quote(domain, safe='.-')}"
    )

    print("RDAP Server:", rdap_server)

    print("Querying domain registration information...")

    data = fetch_json(rdap_url)

    events = extract_events(data)

    secure_dns = data.get("secureDNS", {})

    if not isinstance(secure_dns, dict):
        secure_dns = {}

    report = {

        "platform": "UNKNOWN-X",

        "analysis_type": "DOMAIN_REGISTRATION_INTELLIGENCE",

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "queried_domain": domain,

        "rdap_server": rdap_server,

        "rdap_query_url": rdap_url,

        "domain_information": {

            "domain_name": data.get("ldhName"),

            "unicode_name": data.get("unicodeName"),

            "handle": data.get("handle"),

            "status": data.get("status", []),

            "created_date": get_event_date(
                events,
                "registration"
            ),

            "updated_date": get_event_date(
                events,
                "last changed"
            ),

            "expiration_date": get_event_date(
                events,
                "expiration"
            ),

            "events": events
        },

        "registrar_information": extract_registrar(data),

        "nameservers": extract_nameservers(data),

        "dnssec_information": {

            "delegation_signed": secure_dns.get(
                "delegationSigned"
            ),

            "ds_records": secure_dns.get("dsData", [])

        },

        "registration_entities": extract_entity_roles(data),

        "privacy_indicators": {

            "redaction_extension_present": (
                "redacted" in data
            ),

            "note": (
                "RDAP privacy or redaction indicators may be "
                "incomplete. Missing contact information alone "
                "does not prove privacy protection."
            )
        },

        "notices": extract_notices(data),

        "remarks": extract_remarks(data),

        "data_source": "IANA RDAP Bootstrap and Authoritative RDAP",

        "limitations": [

            "Some registries do not publish all registration fields.",

            "Expiration dates may be unavailable.",

            "Privacy redaction depends on registry and registrar policies.",

            "Registration information does not prove who currently controls a domain.",

            "RDAP records may change over time.",

            "This module performs registration lookup only.",

            "RDAP registration data is not a malware verdict."
        ]

    }

    return report


def save_report(report):

    domain_name = (
        report["queried_domain"].replace(".", "_")
    )

    report_path = (
        REPORT_DIR / f"{domain_name}_domain_report.json"
    )

    checksum_path = (
        REPORT_DIR / f"{domain_name}_domain_report.json.sha256"
    )

    content = json.dumps(
        report,
        indent=4,
        ensure_ascii=False
    )

    report_path.write_text(
        content,
        encoding="utf-8"
    )

    checksum = hashlib.sha256(
        report_path.read_bytes()
    ).hexdigest()

    checksum_path.write_text(
        checksum + "\n",
        encoding="utf-8"
    )

    return report_path, checksum


def main():

    if len(sys.argv) != 2:

        print(
            "Usage: python core/domain_intelligence.py <DOMAIN>"
        )

        return 1

    domain = sys.argv[1]

    print("\nUNKNOWN-X DOMAIN INTELLIGENCE")
    print("=" * 45)

    try:

        report = analyze_domain(domain)

        report_path, checksum = save_report(report)

        print("\nDOMAIN ANALYSIS RESULTS")
        print("=" * 45)

        print(
            json.dumps(
                report,
                indent=4,
                ensure_ascii=False
            )
        )

        print("\nReport:", report_path)

        print("SHA-256:", checksum)

        print("\nDOMAIN ANALYSIS COMPLETED")

        return 0

    except (
        ValueError,
        RuntimeError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError
    ) as error:

        print("\nDOMAIN ANALYSIS FAILED")

        print("Reason:", error)

        return 1


if __name__ == "__main__":
    sys.exit(main())
