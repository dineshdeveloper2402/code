import json
import hashlib
import sys

from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY = BASE_DIR / "evidence" / "registry.json"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORTS_DIR = BASE_DIR / "reports"

MAX_BYTES = 20 * 1024 * 1024


def load_json(path):

    if not path.is_file():
        return None

    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def calculate_sha256(path):

    digest = hashlib.sha256()

    with open(path, "rb") as file:
        while True:
            chunk = file.read(1024 * 1024)

            if not chunk:
                break

            digest.update(chunk)

    return digest.hexdigest()


def classify_risk(score):

    if score >= 80:
        return "CRITICAL"

    elif score >= 50:
        return "HIGH"

    elif score >= 20:
        return "MODERATE"

    return "LOW"


def main():

    if len(sys.argv) != 2:
        print("Usage: python core/risk_scorer.py <EVIDENCE_ID>")
        sys.exit(1)

    evidence_id = sys.argv[1]

    try:

        registry = load_json(REGISTRY)

        if not isinstance(registry, dict):
            raise ValueError("Invalid evidence registry.")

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

        if not stored_name or Path(stored_name).name != stored_name:
            raise ValueError("Invalid evidence filename.")

        evidence_path = EVIDENCE_DIR / stored_name

        if not evidence_path.is_file():
            raise FileNotFoundError("Evidence file not found.")

        current_hash = calculate_sha256(evidence_path)

        expected_hash = record.get("sha256", "")

        integrity_verified = (
            bool(expected_hash)
            and current_hash == expected_hash
        )

        reports = {
            "suspicious": load_json(
                REPORTS_DIR /
                f"{evidence_id}_suspicious_report.json"
            ),
            "ioc": load_json(
                REPORTS_DIR /
                f"{evidence_id}_ioc_report.json"
            ),
            "entropy": load_json(
                REPORTS_DIR /
                f"{evidence_id}_entropy_report.json"
            ),
            "yara": load_json(
                REPORTS_DIR /
                f"{evidence_id}_yara_report.json"
            ),
            "pe": load_json(
                REPORTS_DIR /
                f"{evidence_id}_pe_report.json"
            )
        }

        score = 0
        findings = []
        available_reports = []

        if integrity_verified:
            findings.append({
                "category": "INTEGRITY",
                "points": 0,
                "details": "Evidence SHA-256 matches registry."
            })
        else:
            score += 100

            findings.append({
                "category": "INTEGRITY_FAILURE",
                "points": 100,
                "details": "Evidence SHA-256 does not match registry."
            })

        # Suspicious indicators

        suspicious = reports["suspicious"]

        if isinstance(suspicious, dict):

            available_reports.append("SUSPICIOUS_SCANNER")

            indicator_list = suspicious.get("findings", [])

            if isinstance(indicator_list, list):

                count = len(indicator_list)
                points = min(count * 15, 45)

                score += points

                if count:
                    findings.append({
                        "category": "SUSPICIOUS_INDICATORS",
                        "count": count,
                        "points": points,
                        "details": "Static suspicious indicators detected."
                    })

        # Network IOCs

        ioc = reports["ioc"]

        if isinstance(ioc, dict):

            available_reports.append("IOC_EXTRACTOR")

            indicators = ioc.get("indicators", {})

            if isinstance(indicators, dict):

                network_count = sum(
                    len(indicators.get(category, []))
                    for category in [
                        "ipv4_addresses",
                        "domains",
                        "urls"
                    ]
                    if isinstance(indicators.get(category, []), list)
                )

                points = min(network_count * 2, 20)

                score += points

                if network_count:
                    findings.append({
                        "category": "NETWORK_IOCS",
                        "count": network_count,
                        "points": points,
                        "details": "Potential network indicators extracted."
                    })

        # Entropy analysis

        entropy = reports["entropy"]

        if isinstance(entropy, dict):

            available_reports.append("ENTROPY_ANALYZER")

            high_sections = entropy.get(
                "high_entropy_sections", 0
            )

            if isinstance(high_sections, int) and high_sections > 0:

                points = min(high_sections * 5, 10)

                score += points

                findings.append({
                    "category": "HIGH_ENTROPY",
                    "count": high_sections,
                    "points": points,
                    "details": "High-entropy sections identified."
                })

        # YARA analysis

        yara_report = reports["yara"]

        if isinstance(yara_report, dict):

            available_reports.append("YARA_SCANNER")

            matched_rules = yara_report.get(
                "matched_rules", []
            )

            if isinstance(matched_rules, list):

                suspicious_matches = [
                    match for match in matched_rules
                    if isinstance(match, dict)
                    and match.get("metadata", {}).get(
                        "category"
                    ) != "LAB_TEST"
                ]

                match_count = len(suspicious_matches)

                points = min(match_count * 20, 40)

                score += points

                if match_count:
                    findings.append({
                        "category": "YARA_MATCHES",
                        "count": match_count,
                        "points": points,
                        "details": "Non-laboratory YARA rules matched."
                    })

                lab_matches = len(matched_rules) - match_count

                if lab_matches:
                    findings.append({
                        "category": "LABORATORY_YARA_MATCHES",
                        "count": lab_matches,
                        "points": 0,
                        "details": "Laboratory demonstration matches excluded from risk score."
                    })

        # PE analysis is informational only.
        # PE format detection alone does not establish maliciousness.

        pe_report = reports["pe"]

        if isinstance(pe_report, dict):

            available_reports.append("PE_ANALYZER")

        score = min(score, 100)

        assessment = classify_risk(score)

        report = {
            "platform": "UNKNOWN-X",
            "analysis_type": "MALWARE_RISK_ASSESSMENT",
            "evidence_id": evidence_id,
            "filename": stored_name,
            "analysis_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "integrity_verified": integrity_verified,
            "expected_sha256": expected_hash,
            "current_sha256": current_hash,
            "risk_score": score,
            "risk_level": assessment,
            "findings": findings,
            "analysis_modules_available": available_reports,
            "missing_analysis_modules": [
                name for name in [
                    "SUSPICIOUS_SCANNER",
                    "IOC_EXTRACTOR",
                    "ENTROPY_ANALYZER",
                    "YARA_SCANNER",
                    "PE_ANALYZER"
                ]
                if name not in available_reports
            ],
            "limitations": [
                "Risk score is a heuristic, not a probability.",
                "Indicators do not independently prove malware.",
                "Missing reports may reduce assessment completeness.",
                "Laboratory YARA matches are excluded.",
                "High entropy does not prove malicious activity.",
                "This assessment does not replace expert analysis.",
                "No evidence file is executed."
            ]
        }

        REPORTS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        report_path = REPORTS_DIR / (
            f"{evidence_id}_risk_report.json"
        )

        with open(
            report_path,
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(report, file, indent=4)

        report_hash = calculate_sha256(report_path)

        checksum_path = Path(str(report_path) + ".sha256")

        checksum_path.write_text(
            report_hash + "  " + report_path.name + "\n",
            encoding="utf-8"
        )

        print("\nUNKNOWN-X MALWARE RISK ASSESSMENT")
        print("---------------------------------")

        print("Evidence ID:", evidence_id)
        print("Filename:", stored_name)
        print("Integrity Verified:", integrity_verified)
        print("Risk Score:", score, "/ 100")
        print("Risk Level:", assessment)

        print("\nFindings:")

        for finding in findings:
            print(
                finding["category"],
                "| Points:",
                finding["points"]
            )

        print("\nAvailable Modules:", len(available_reports))
        print("Missing Modules:", len(report["missing_analysis_modules"]))

        print("\nReport:", report_path)
        print("\nRISK ASSESSMENT COMPLETED")

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        json.JSONDecodeError
    ) as error:

        print("Risk assessment failed:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
