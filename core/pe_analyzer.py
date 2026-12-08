import json
import struct
import hashlib
import sys

from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORTS_DIR = BASE_DIR / "reports"

MAX_BYTES = 20 * 1024 * 1024

MACHINE_TYPES = {
    0x014c: "x86 (32-bit)",
    0x8664: "x64 (64-bit)",
    0x01c0: "ARM",
    0x01c4: "ARMv7",
    0xAA64: "ARM64"
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def parse_pe(data):

    result = {
        "is_pe": False,
        "dos_signature": None,
        "pe_signature": None,
        "machine": None,
        "number_of_sections": None,
        "timestamp": None,
        "optional_header_magic": None,
        "entry_point": None,
        "image_base": None,
        "characteristics": None,
        "sections": [],
        "errors": []
    }

    if len(data) < 64:
        result["errors"].append("File too small for DOS header.")
        return result

    if data[:2] != b"MZ":
        result["errors"].append("Missing MZ signature.")
        return result

    result["dos_signature"] = "MZ"

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]

    if pe_offset > len(data) - 24:
        result["errors"].append("Invalid PE header offset.")
        return result

    if data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        result["errors"].append("Missing PE signature.")
        return result

    result["pe_signature"] = "PE"

    coff_offset = pe_offset + 4

    (
        machine,
        number_of_sections,
        timestamp,
        _,
        _,
        optional_header_size,
        characteristics
    ) = struct.unpack_from("<HHIIIHH", data, coff_offset)

    result["machine"] = {
        "value": hex(machine),
        "name": MACHINE_TYPES.get(machine, "Unknown")
    }

    result["number_of_sections"] = number_of_sections
    result["timestamp"] = timestamp
    result["characteristics"] = hex(characteristics)

    optional_offset = coff_offset + 20

    if optional_offset + optional_header_size > len(data):
        result["errors"].append("Incomplete optional header.")
        return result

    if optional_header_size < 2:
        result["errors"].append("Optional header too small.")
        return result

    magic = struct.unpack_from(
        "<H", data, optional_offset
    )[0]

    result["optional_header_magic"] = hex(magic)

    if magic == 0x10b:
        result["architecture_format"] = "PE32"
        entry_offset = 16
        image_base_offset = 28
        image_base_format = "<I"

    elif magic == 0x20b:
        result["architecture_format"] = "PE32+"
        entry_offset = 16
        image_base_offset = 24
        image_base_format = "<Q"

    else:
        result["errors"].append("Unknown optional header format.")
        return result

    if optional_header_size < image_base_offset + struct.calcsize(
        image_base_format
    ):
        result["errors"].append("Optional header fields incomplete.")
        return result

    result["entry_point"] = hex(
        struct.unpack_from(
            "<I", data, optional_offset + entry_offset
        )[0]
    )

    result["image_base"] = hex(
        struct.unpack_from(
            image_base_format,
            data,
            optional_offset + image_base_offset
        )[0]
    )

    section_offset = optional_offset + optional_header_size

    section_table_size = number_of_sections * 40

    if section_offset + section_table_size > len(data):
        result["errors"].append("Incomplete section table.")
        return result

    for index in range(number_of_sections):

        offset = section_offset + (index * 40)

        section = data[offset:offset + 40]

        name = section[:8].split(b"\x00", 1)[0].decode(
            "ascii", errors="replace"
        )

        (
            virtual_size,
            virtual_address,
            raw_size,
            raw_pointer
        ) = struct.unpack_from("<IIII", section, 8)

        section_characteristics = struct.unpack_from(
            "<I", section, 36
        )[0]

        result["sections"].append({
            "name": name,
            "virtual_size": virtual_size,
            "virtual_address": hex(virtual_address),
            "raw_size": raw_size,
            "raw_pointer": raw_pointer,
            "characteristics": hex(section_characteristics)
        })

    result["is_pe"] = True

    return result


def main():

    if len(sys.argv) != 2:
        print("Usage: python core/pe_analyzer.py <EVIDENCE_ID>")
        sys.exit(1)

    evidence_id = sys.argv[1]

    try:

        with open(REGISTRY, "r", encoding="utf-8") as file:
            registry = json.load(file)

        if not isinstance(registry, dict):
            raise ValueError("Invalid registry structure.")

        records = registry.get("evidence", [])

        if not isinstance(records, list):
            raise ValueError("Invalid evidence records.")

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

        if (
            not stored_name
            or Path(stored_name).name != stored_name
        ):
            raise ValueError("Invalid evidence filename.")

        evidence_path = EVIDENCE_DIR / stored_name

        if not evidence_path.is_file():
            raise FileNotFoundError("Evidence file not found.")

        with open(evidence_path, "rb") as file:
            data = file.read(MAX_BYTES + 1)

        truncated = len(data) > MAX_BYTES

        if truncated:
            data = data[:MAX_BYTES]

        pe_data = parse_pe(data)

        report = {
            "platform": "UNKNOWN-X",
            "analysis_type": "PE_STATIC_ANALYSIS",
            "evidence_id": evidence_id,
            "filename": stored_name,
            "analysis_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "bytes_scanned": len(data),
            "scan_truncated": truncated,
            "sha256_scanned_data": sha256(data),
            "pe_analysis": pe_data,
            "limitations": [
                "Static PE header analysis only.",
                "No executable is launched.",
                "Malformed files may contain misleading headers.",
                "PE metadata does not establish maliciousness.",
                "Only the first 20 MB is examined."
            ]
        }

        REPORTS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        report_path = REPORTS_DIR / (
            f"{evidence_id}_pe_report.json"
        )

        with open(
            report_path,
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(report, file, indent=4)

        report_hash = hashlib.sha256(
            report_path.read_bytes()
        ).hexdigest()

        checksum_path = Path(str(report_path) + ".sha256")

        checksum_path.write_text(
            report_hash + "  " + report_path.name + "\n",
            encoding="utf-8"
        )

        print("\nUNKNOWN-X PE STATIC ANALYZER")
        print("----------------------------")

        print("Evidence ID:", evidence_id)
        print("Filename:", stored_name)
        print("Bytes Scanned:", len(data))
        print("PE Detected:", pe_data["is_pe"])

        if pe_data["is_pe"]:
            print("Machine:", pe_data["machine"]["name"])
            print(
                "Architecture:",
                pe_data.get("architecture_format")
            )
            print(
                "Sections:",
                pe_data["number_of_sections"]
            )
            print("Entry Point:", pe_data["entry_point"])

        else:
            print("Analysis:", "Not a valid PE file")

        print("Errors:", len(pe_data["errors"]))
        print("Report:", report_path)
        print("\nPE ANALYSIS COMPLETED")

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        struct.error,
        json.JSONDecodeError
    ) as error:

        print("PE analysis failed:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
