import ast
import json
import hashlib
import py_compile

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]

MODULE_DIR = BASE_DIR / "modules" / "windows"

REPORT_DIR = BASE_DIR / "reports"


MODULES = {
    "system_collector.py": [
        "collect_windows_information",
        "main"
    ],

    "process_intelligence.py": [
        "collect_process_information",
        "main"
    ],

    "network_intelligence.py": [
        "collect_network_information",
        "main"
    ],

    "event_log_analyzer.py": [
        "collect_event_logs",
        "main"
    ],

    "usb_forensics.py": [
        "collect_usb_information",
        "main"
    ],

    "persistence_audit.py": [
        "collect_persistence_information",
        "main"
    ],

    "security_analyzer.py": [
        "collect_security_information",
        "main"
    ],

    "endpoint_evidence_collector.py": [
        "collect_endpoint_evidence",
        "save_evidence",
        "main"
    ],

    "investigation_timeline.py": [
        "collect_windows_timeline",
        "main"
    ]
}


def calculate_sha256(file_path):

    digest = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):

            digest.update(chunk)

    return digest.hexdigest()


def validate_module(filename, required_functions):

    module_path = MODULE_DIR / filename

    result = {
        "module": filename,
        "file_exists": False,
        "syntax_valid": False,
        "functions_valid": False,
        "sha256": None,
        "missing_functions": [],
        "status": "FAILED",
        "errors": []
    }

    if not module_path.is_file():

        result["errors"].append(
            "Module file not found."
        )

        return result

    result["file_exists"] = True

    try:

        with open(
            module_path,
            "r",
            encoding="utf-8"
        ) as file:

            source = file.read()

        # AST validation
        syntax_tree = ast.parse(
            source,
            filename=str(module_path)
        )

        result["syntax_valid"] = True

        # Required function validation
        available_functions = {
            node.name
            for node in ast.walk(syntax_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }

        missing = [
            function
            for function in required_functions
            if function not in available_functions
        ]

        result["missing_functions"] = missing

        result["functions_valid"] = (
            len(missing) == 0
        )

        # Python bytecode compilation
        py_compile.compile(
            str(module_path),
            doraise=True
        )

        # SHA-256
        result["sha256"] = calculate_sha256(
            module_path
        )

        if (
            result["syntax_valid"]
            and result["functions_valid"]
        ):

            result["status"] = "PASS"

        else:

            result["status"] = "FAILED"

    except Exception as error:

        result["errors"].append(
            str(error)
        )

    return result


def main():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print("\nUNKNOWN-X WINDOWS MODULE VALIDATOR")
    print("=" * 50)

    results = []

    for index, (filename, functions) in enumerate(
        MODULES.items(),
        start=1
    ):

        print(
            f"\n[{index}/{len(MODULES)}] Validating {filename}"
        )

        result = validate_module(
            filename,
            functions
        )

        results.append(result)

        print(
            "Status:",
            result["status"]
        )

        if result["errors"]:

            for error in result["errors"]:
                print("Error:", error)

        if result["missing_functions"]:

            print(
                "Missing Functions:",
                result["missing_functions"]
            )

    passed = sum(
        item["status"] == "PASS"
        for item in results
    )

    failed = len(results) - passed

    overall_status = (
        "VALIDATION_PASSED"
        if failed == 0
        else "VALIDATION_FAILED"
    )

    report = {
        "platform": "UNKNOWN-X",

        "validation_type": "WINDOWS_MODULE_VALIDATION",

        "validation_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "total_modules": len(MODULES),

        "passed_modules": passed,

        "failed_modules": failed,

        "overall_status": overall_status,

        "module_results": results,

        "limitations": [
            "This validator checks Python source structure and syntax.",
            "It does not execute Windows PowerShell commands.",
            "It does not verify Windows permissions or CIM functionality.",
            "A passing result does not prove runtime correctness."
        ]
    }

    report_path = (
        REPORT_DIR /
        "windows_module_validation_report.json"
    )

    with open(
        report_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    report_hash = calculate_sha256(
        report_path
    )

    hash_path = report_path.with_suffix(
        ".json.sha256"
    )

    with open(
        hash_path,
        "w",
        encoding="utf-8"
    ) as file:

        file.write(
            f"{report_hash}  {report_path.name}\n"
        )

    print("\n" + "=" * 50)

    print("WINDOWS MODULE VALIDATION SUMMARY")

    print("=" * 50)

    print("Total Modules:", len(MODULES))
    print("Passed:", passed)
    print("Failed:", failed)

    print("Overall Status:", overall_status)

    print("\nReport:", report_path)

    print("SHA-256:", report_hash)


if __name__ == "__main__":
    main()
