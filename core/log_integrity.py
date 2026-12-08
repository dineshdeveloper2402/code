import hashlib
import json
import argparse

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "logs" / "security_audit.json"
BASELINE = BASE_DIR / "database" / "audit_baseline.json"


def calculate_hash(path):

    sha256 = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def save_baseline():

    if not LOG_FILE.is_file():
        print("ERROR: Audit log not found.")
        return

    BASELINE.parent.mkdir(parents=True, exist_ok=True)

    data = {
        "filename": LOG_FILE.name,
        "sha256": calculate_hash(LOG_FILE)
    }

    temp = BASELINE.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=4))
    temp.replace(BASELINE)

    print("AUDIT BASELINE CREATED")
    print("SHA-256:", data["sha256"])


def verify_log():

    if not LOG_FILE.is_file() or not BASELINE.is_file():
        print("ERROR: Log or baseline not found.")
        return

    data = json.loads(BASELINE.read_text())

    expected = data["sha256"]
    actual = calculate_hash(LOG_FILE)

    print("\nUNKNOWN-X LOG INTEGRITY CHECK")
    print("------------------------------")
    print("Expected:", expected)
    print("Current: ", actual)

    if expected == actual:
        print("\nRESULT: LOG INTEGRITY VERIFIED")
    else:
        print("\nRESULT: LOG MODIFIED")


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["record", "verify"]
    )

    args = parser.parse_args()

    try:

        if args.action == "record":
            save_baseline()

        elif args.action == "verify":
            verify_log()

    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("Operation failed:", error)

