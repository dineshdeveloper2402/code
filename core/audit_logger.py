import json
import uuid

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "logs" / "security_audit.json"


def write_log(event, details):

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    entry = {
        "log_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "details": details
    }

    logs = []

    if LOG_FILE.exists():
        with open(LOG_FILE, "r") as file:
            logs = json.load(file)

    logs.append(entry)

    temp = LOG_FILE.with_suffix(".tmp")
    temp.write_text(json.dumps(logs, indent=4))
    temp.replace(LOG_FILE)

    print("AUDIT EVENT RECORDED")
    print("Event:", event)
    print("Log ID:", entry["log_id"])


def show_logs():

    if not LOG_FILE.exists():
        print("No audit logs found.")
        return

    with open(LOG_FILE, "r") as file:
        logs = json.load(file)

    print("\nUNKNOWN-X SECURITY AUDIT LOG")
    print("-----------------------------")

    for entry in logs:
        print("\nTimestamp:", entry["timestamp"])
        print("Event:", entry["event"])
        print("Details:", entry["details"])


if __name__ == "__main__":

    import argparse

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["record", "view"]
    )

    parser.add_argument("--event", default="MANUAL_TEST")
    parser.add_argument("--details", default="Audit logger test")

    args = parser.parse_args()

    if args.action == "record":
        write_log(args.event, args.details)

    elif args.action == "view":
        show_logs()
