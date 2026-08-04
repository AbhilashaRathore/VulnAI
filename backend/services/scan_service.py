import os

from scanner.security_scanner import scan_code_full
from ai.ai_service import (
    generate_full_analysis,
    generate_executive_summary
)

from config import SUPPORTED_EXTENSIONS


def scan_file(filepath):
    """
    Scan a single source code file.
    """

    ext = os.path.splitext(filepath)[1].lower()

    if ext not in SUPPORTED_EXTENSIONS:

        return {
            "findings": [],
            "summary": {},
            "risk_score": {}
        }

    try:

        with open(
            filepath,
            "r",
            encoding="utf-8",
            errors="ignore"
        ) as f:

            code = f.read()

        return scan_code_full(code, filename=os.path.basename(filepath))

    except Exception as e:

        print("Scan Error:", e)

        return {
            "findings": [],
            "summary": {},
            "risk_score": {}
        }


def process_scan(filepath):
    """
    Scan one file and enhance findings with AI.
    """

    report = scan_file(filepath)

    findings = report.get("findings", [])

    if findings:
        # Instant local enrichment (avoid OpenRouter latency)
        ai_results = generate_full_analysis(findings, use_ai=False)
        for i, finding in enumerate(findings):
            if i < len(ai_results):
                finding["reasoning"] = ai_results[i].get("reasoning", "")
                finding["secure_rewrite"] = ai_results[i].get("secure_rewrite", "")
            else:
                finding["reasoning"] = ""
                finding["secure_rewrite"] = ""
        report["summary_text"] = generate_executive_summary(findings, use_ai=False)
    else:
        report["summary_text"] = "No vulnerabilities found."

    return report


def process_multiple_files(filepaths, base_folder=None):
    """
    Scan multiple files.
    """

    all_findings = []

    total_summary = {

        "total_findings": 0,

        "severity_counts": {

            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0
        }

    }

    total_score = 0

    for filepath in filepaths:

        report = process_scan(filepath)

        findings = report.get("findings", [])

        if base_folder:

            filename = os.path.relpath(
                filepath,
                base_folder
            )

        else:

            filename = os.path.basename(filepath)

        for item in findings:

            item["file"] = filename

        all_findings.extend(findings)

        summary = report.get("summary", {})

        total_summary["total_findings"] += summary.get(
            "total_findings",
            0
        )

        for severity in [

            "Critical",
            "High",
            "Medium",
            "Low"

        ]:

            total_summary["severity_counts"][severity] += (

                summary.get(
                    "severity_counts",
                    {}
                ).get(severity, 0)

            )

        total_score += report.get(
            "risk_score",
            {}
        ).get(
            "score",
            0
        )

    if total_score > 60:

        level = "Critical Risk"

    elif total_score > 30:

        level = "High Risk"

    elif total_score > 10:

        level = "Medium Risk"

    else:

        level = "Low Risk"

    return {

        "findings": all_findings,

        "summary": total_summary,

        "risk_score": {

            "score": total_score,

            "risk_level": level

        }

    }