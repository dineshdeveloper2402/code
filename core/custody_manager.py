import json
import argparse

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
REGISTRY = BASE_DIR / "evidence" / "registry.json"


def load_registry():
    if not REGISTRY.exists():
        raise FileNotFoundError("Evidence registry not found.")

    with open(REGISTRY, "r") as file:
        return json.load(file)


def save_registry(data):
    temp = REGISTRY.with_suffix(".tmp")

    temp.write_text(json.dumps(data, indent=4))
    temp.replace(REGISTRY)


def add_event(evidence_id, event, details):

    registry = load_registry()

    record = next(
        (
            item for item in registry["evidence"]
            if item["evidence_id"] == evidence_id
        ),
        None
    )

    if record is None:
        print("ERROR: Evidence ID not found.")
        return

    event_record = {
        "event": event,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "details": details
    }

    record.setdefault("custody_history", []).append(event_record)

    save_registry(registry)

    print("\nUNKNOWN-X CUSTODY MANAGER")
    print("--------------------------")
    print("Evidence ID:", evidence_id)
    print("Event:", event)
    print("Status: EVENT RECORDED")


def show_history(evidence_id):

    registry = load_registry()

    record = next(
        (
            item for item in registry["evidence"]
            if item["evidence_id"] == evidence_id
        ),
        None
    )

    if record is None:
        print("ERROR: Evidence ID not found.")
        return

    print("\nUNKNOWN-X CHAIN OF CUSTODY")
    print("---------------------------")
    print("Evidence:", record["original_filename"])

    for index, event in enumerate(
        record.get("custody_history", []), start=1
    ):
        print(f"\nEvent {index}")
        print("Type:", event["event"])
        print("Timestamp:", event["timestamp"])
        print("Details:", event["details"])


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["verify", "transfer", "history"]
    )

    parser.add_argument("evidence_id")

    parser.add_argument(
        "--details",
        default="No additional details provided."
    )

    args = parser.parse_args()

    try:

        if args.action == "verify":
            add_event(
                args.evidence_id,
                "EVIDENCE_VERIFIED",
                args.details
            )

        elif args.action == "transfer":
            add_event(
                args.evidence_id,
                "EVIDENCE_TRANSFER_RECORDED",
                args.details
            )

        elif args.action == "history":
            show_history(args.evidence_id)

    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("Operation failed:", error)
