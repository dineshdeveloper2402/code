import json
import hashlib
import platform
import shutil
import os
import sys

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"


def get_cpu_usage():

    try:
        with open("/proc/stat", "r") as file:
            values = list(map(int, file.readline().split()[1:]))

        idle = values[3]
        total = sum(values)

        return {
            "total_jiffies": total,
            "idle_jiffies": idle
        }

    except (OSError, ValueError, IndexError):
        return {"status": "UNAVAILABLE"}


def get_memory_usage():

    memory = {}

    try:
        with open("/proc/meminfo", "r") as file:
            for line in file:
                key, value = line.split(":", 1)
                memory[key] = int(value.strip().split()[0])

        total = memory["MemTotal"]
        available = memory["MemAvailable"]
        used = total - available

        return {
            "total_mb": round(total / 1024, 2),
            "used_mb": round(used / 1024, 2),
            "available_mb": round(available / 1024, 2)
        }

    except (OSError, ValueError, KeyError, IndexError):
        return {"status": "UNAVAILABLE"}


def get_disk_usage():

    usage = shutil.disk_usage(BASE_DIR)

    return {
        "total_gb": round(usage.total / (1024 ** 3), 2),
        "used_gb": round(usage.used / (1024 ** 3), 2),
        "free_gb": round(usage.free / (1024 ** 3), 2)
    }


def generate_report():

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report = {
        "project": "UNKNOWN-X",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "system": platform.system(),
        "release": platform.release(),
        "architecture": platform.machine(),
        "python_version": sys.version.split()[0],
        "cpu_logical_cores": os.cpu_count(),
        "cpu_counters": get_cpu_usage(),
        "memory": get_memory_usage(),
        "disk": get_disk_usage()
    }

    output = REPORT_DIR / "system_health.json"

    output.write_text(json.dumps(report, indent=4))

    report_hash = hashlib.sha256(
        output.read_bytes()
    ).hexdigest()

    checksum_path = Path(str(output) + ".sha256")

    checksum_path.write_text(
        report_hash + "  " + output.name + "\n",
        encoding="utf-8"
    )

    print("\nUNKNOWN-X SYSTEM HEALTH")
    print("------------------------")
    print("OS:", report["system"])
    print("Python:", report["python_version"])
    print("CPU cores:", report["cpu_logical_cores"])
    print("Memory:", report["memory"])
    print("Disk:", report["disk"])
    print("\nReport saved:", output)


if __name__ == "__main__":
    generate_report()
