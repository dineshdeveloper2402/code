import hashlib
import json
import sys
from pathlib import Path
from datetime import datetime, timezone

MANIFEST = Path("database/hash_manifest.json")


def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def load_manifest():
    if MANIFEST.exists():
        return json.loads(MANIFEST.read_text())

    return {}


def save_manifest(data):
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)

    temp_file = MANIFEST.with_suffix(".tmp")
    temp_file.write_text(json.dumps(data, indent=4))
    temp_file.replace(MANIFEST)


def record_file(file_path):
    path = Path(file_path).expanduser().resolve(strict=True)

    if not path.is_file():
        raise ValueError("Not a regular file")

    data = load_manifest()

    data[str(path)] = {
        "sha256": calculate_hash(path),
        "recorded_at": datetime.now(timezone.utc).isoformat()
    }

    save_manifest(data)

    print("BASELINE CREATED")
    print("File:", path)
    print("SHA-256:", data[str(path)]["sha256"])


def verify_file(file_path):
    path = Path(file_path).expanduser().resolve(strict=True)

    data = load_manifest()
    record = data.get(str(path))

    if record is None:
        print("NO BASELINE FOUND")
        return

    current_hash = calculate_hash(path)
    original_hash = record["sha256"]

    if current_hash == original_hash:
        print("INTEGRITY VERIFIED")
    else:
        print("FILE MODIFIED")

    print("Original:", original_hash)
    print("Current: ", current_hash)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage:")
        print("python core/integrity_verifier.py record FILE")
        print("python core/integrity_verifier.py verify FILE")
        sys.exit(1)

    action, file_path = sys.argv[1:]

    try:
        if action == "record":
            record_file(file_path)
        elif action == "verify":
            verify_file(file_path)
        else:
            print("Invalid action")
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("Error:", error)
