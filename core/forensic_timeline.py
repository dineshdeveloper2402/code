import json
import hashlib
import sys
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
AUDIT_LOG = BASE_DIR / "logs" / "security_audit.json"
REPORTS = BASE_DIR / "reports"


def parse_timestamp(value):
    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except (ValueError, TypeError, AttributeError):
        return None


def load_registry():
    with open(REGISTRY, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Invalid registry structure.")

    records = data.get("evidence", [])

    if not isinstance(records, list):
        raise ValueError("Invalid evidence records.")

    return records


def load_audit_logs():
    if not AUDIT_LOG.exists():
        return []

    with open(AUDIT_LOG, "r", encoding="utf-8") as file:
        data = json.load(file)

    if isinstance(data, list):
        return data

    if isinstance(data, dict):
        for key in ("logs", "events", "audit_logs"):
            if isinstance(data.get(key), list):
                return data[key]

    return []


def add_event(events, timestamp, event_type, details):
    parsed = parse_timestamp(timestamp)

    if parsed is None:
        return

    events.append({
        "timestamp": parsed.isoformat(),
        "event_type": event_type,
        "details": details
    })


def main():
    if len(sys.argv) != 2:
        print("Usage: python core/forensic_timeline.py <EVIDENCE_ID>")
        sys.exit(1)

    evidence_id = sys.argv[1]

    try:
        records = load_registry()

        record = next(
            (
                item for item in records
                if isinstance(item, dict)
                and item.get("evidence_id") == evidence_id
            ),
            None
        )

        if record is None:
            raise ValueError("Evidence ID not found.")

        stored_name = record.get("stored_filename", "")

        if not stored_name or Path(stored_name).name != stored_name:
            raise ValueError("Invalid evidence filename.")

        evidence_path = EVIDENCE_DIR / stored_name

        if not evidence_path.is_file():
            raise FileNotFoundError("Evidence file not found.")

        events = []

        add_event(
            events,
            record.get("collection_timestamp"),
            "EVIDENCE_COLLECTED",
            "Evidence registered in UNKNOWN-X."
        )

        for custody in record.get("custody_history", []):
            if isinstance(custody, dict):
                add_event(
                    events,
                    custody.get("timestamp"),
                    custody.get("event", "CUSTODY_EVENT"),
                    custody.get("details", "")
                )

        stat = evidence_path.stat()

        add_event(
            events,
            datetime.fromtimestamp(
                stat.st_mtime,
                timezone.utc
            ).isoformat(),
            "FILE_MODIFIED_TIME",
            "Filesystem modification timestamp."
        )

        add_event(
            events,
            datetime.fromtimestamp(
                stat.st_ctime,
                timezone.utc
            ).isoformat(),
            "METADATA_CHANGE_TIME",
            "Filesystem metadata change timestamp; not creation time."
        )

        audit_logs = load_audit_logs()

        for log in audit_logs:
            if not isinstance(log, dict):
                continue

            details = str(log.get("details", ""))

            associated = (
                log.get("evidence_id") == evidence_id
                or evidence_id in details
                or stored_name in details
            )

            if associated:
                add_event(
                    events,
                    log.get("timestamp"),
                    log.get("event", "AUDIT_EVENT"),
                    details
                )

        events.sort(key=lambda item: item["timestamp"])

        report = {
            "evidence_id": evidence_id,
            "filename": stored_name,
            "generation_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "total_events": len(events),
            "timeline": events,
            "limitations": [
                "Filesystem timestamps may be modified.",
                "Metadata change time is not creation time.",
                "Only audit events associated with this evidence are included.",
                "Timeline ordering does not independently prove event authenticity."
            ]
        }

        REPORTS.mkdir(parents=True, exist_ok=True)

        report_path = REPORTS / (
            f"{evidence_id}_forensic_timeline.json"
        )

        with open(report_path, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        report_hash = hashlib.sha256(
            report_path.read_bytes()
        ).hexdigest()

        checksum_path = Path(str(report_path) + ".sha256")

        checksum_path.write_text(
            report_hash + "  " + report_path.name + "\n",
            encoding="utf-8"
        )

        print("\nUNKNOWN-X FORENSIC TIMELINE")
        print("---------------------------")
        print("Evidence ID:", evidence_id)
        print("Filename:", stored_name)
        print("Total Events:", len(events))

        for event in events:
            print(
                event["timestamp"],
                "|",
                event["event_type"],
                "|",
                event["details"]
            )

        print("\nReport:", report_path)
        print("\nTIMELINE GENERATION COMPLETED")

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        json.JSONDecodeError
    ) as error:
        print("Timeline generation failed:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
