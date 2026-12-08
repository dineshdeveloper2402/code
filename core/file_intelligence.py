import hashlib
import json
import argparse
from pathlib import Path
from datetime import datetime, timezone


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def analyze_file(file_path):
    path = Path(file_path).expanduser().resolve(strict=True)

    if not path.is_file():
        raise ValueError("Input must be a regular file.")

    stat = path.stat()

    result = {
        "file_name": path.name,
        "file_extension": path.suffix.lower(),
        "file_size_bytes": stat.st_size,
        "modified_timestamp": datetime.fromtimestamp(
            stat.st_mtime, timezone.utc
        ).isoformat(),
        "sha256": calculate_sha256(path),
        "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "ANALYZED"
    }

    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("file")
    args = parser.parse_args()

    try:
        report = analyze_file(args.file)
        print(json.dumps(report, indent=4))
    except (OSError, ValueError) as error:
        print(f"Analysis failed: {error}")
