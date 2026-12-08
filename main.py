import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def run_module(module, *args):

    script = BASE_DIR / module

    if not script.is_file():
        print("ERROR: Module not found:", module)
        return

    command = [sys.executable, str(script), *args]

    print("\nStarting UNKNOWN-X module...\n")

    try:
        result = subprocess.run(
            command,
            cwd=BASE_DIR,
            timeout=180
        )

        if result.returncode == 0:
            print("\nMODULE EXECUTION COMPLETED")
        else:
            print("\nMODULE EXIT CODE:", result.returncode)

    except subprocess.TimeoutExpired:
        print("\nERROR: Module execution timed out.")

    except OSError as error:
        print("\nERROR:", error)


def get_evidence_id():

    return input("\nEnter Evidence ID: ").strip()


def dashboard():

    while True:

        print("\n========================================")
        print("          UNKNOWN-X PLATFORM")
        print("       DIGITAL FORENSICS & THREAT LAB")
        print("========================================")

        print("\n[ CORE FORENSICS ]")
        print("1. File Intelligence")
        print("2. Evidence Collection")
        print("3. Evidence Registry")
        print("4. Security Audit Logs")
        print("5. Log Integrity Verification")
        print("6. System Health Monitor")
        print("7. Evidence Integrity Verification")
        print("8. Chain of Custody History")
        print("9. Record Custody Verification")
        print("10. Generate Forensic Report")

        print("\n[ STATIC MALWARE ANALYSIS ]")
        print("11. String Extractor")
        print("12. IOC Extractor")
        print("13. Entropy Analyzer")
        print("14. PE Static Analyzer")
        print("15. YARA Scanner")
        print("16. Malware Risk Scoring")
        print("17. Automated Investigation")

        print("\n[ ADVANCED FORENSIC INTELLIGENCE ]")
        print("18. Advanced File Signature Intelligence")
        print("19. Report Correlation Engine")
        print("20. Investigation Reliability Engine")
        print("21. Evidence Cross-Verification")
        print("22. Master Investigation Report")

        print("\n[ NETWORK & THREAT INTELLIGENCE ]")
        print("23. URL Redirect & Chain Intelligence")

        print("\n[ SYSTEM ]")
        print("0. Exit")

        choice = input("\nSelect option: ").strip()

        if choice == "1":

            path = input("Enter file path: ").strip()
            run_module("core/file_intelligence.py", path)

        elif choice == "2":

            path = input("Enter file path: ").strip()
            run_module("core/evidence_collector.py", path)

        elif choice == "3":

            run_module("core/evidence_auditor.py", "list")

        elif choice == "4":

            run_module("core/audit_logger.py", "view")

        elif choice == "5":

            run_module("core/log_integrity.py", "verify")

        elif choice == "6":

            run_module("core/system_monitor.py")

        elif choice == "7":

            evidence_id = get_evidence_id()
            run_module(
                "core/evidence_auditor.py",
                "verify",
                evidence_id
            )

        elif choice == "8":

            evidence_id = get_evidence_id()
            run_module(
                "core/custody_manager.py",
                "history",
                evidence_id
            )

        elif choice == "9":

            evidence_id = get_evidence_id()
            details = input(
                "Enter verification details: "
            ).strip()

            run_module(
                "core/custody_manager.py",
                "verify",
                evidence_id,
                "--details",
                details
            )

        elif choice == "10":

            evidence_id = get_evidence_id()
            run_module(
                "core/report_generator.py",
                evidence_id
            )

        elif choice == "11":

            evidence_id = get_evidence_id()
            run_module(
                "core/string_extractor.py",
                evidence_id
            )

        elif choice == "12":

            evidence_id = get_evidence_id()
            run_module(
                "core/ioc_extractor.py",
                evidence_id
            )

        elif choice == "13":

            evidence_id = get_evidence_id()
            run_module(
                "core/entropy_analyzer.py",
                evidence_id
            )

        elif choice == "14":

            evidence_id = get_evidence_id()
            run_module(
                "core/pe_analyzer.py",
                evidence_id
            )

        elif choice == "15":

            evidence_id = get_evidence_id()
            run_module(
                "core/yara_scanner.py",
                evidence_id
            )

        elif choice == "16":

            evidence_id = get_evidence_id()
            run_module(
                "core/risk_scorer.py",
                evidence_id
            )

        elif choice == "17":

            evidence_id = get_evidence_id()
            run_module(
                "core/investigation_engine.py",
                evidence_id
            )

        elif choice == "18":

            evidence_id = get_evidence_id()
            run_module(
                "core/file_type_detector.py",
                evidence_id
            )

        elif choice == "19":

            evidence_id = get_evidence_id()
            run_module(
                "core/report_correlator.py",
                evidence_id
            )

        elif choice == "20":

            evidence_id = get_evidence_id()
            run_module(
                "core/reliability_engine.py",
                evidence_id
            )

        elif choice == "21":

            evidence_id = get_evidence_id()
            run_module(
                "core/evidence_cross_verifier.py",
                evidence_id
            )

        elif choice == "22":

            evidence_id = get_evidence_id()
            run_module(
                "core/master_report_generator.py",
                evidence_id
            )

        elif choice == "23":

            url = input(
                "\nEnter authorized URL for redirect analysis: "
            ).strip()

            if not url:
                print("\nERROR: URL cannot be empty.")
            else:
                run_module(
                    "core/url_redirect_intelligence.py",
                    url
                )

        elif choice == "0":

            print("\nUNKNOWN-X session closed.")
            break

        else:

            print("\nInvalid option. Try again.")


if __name__ == "__main__":

    dashboard()
