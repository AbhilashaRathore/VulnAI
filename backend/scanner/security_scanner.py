"""
=========================================
Security Scanner Engine
AI Vulnerability Analyzer
=========================================
"""

import re
from scanner.rules import RULES
from config import SEVERITY_WEIGHTS


def calculate_risk_score(findings):
    """
    Calculate security score and severity counts.
    """

    score = 100

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for finding in findings:

        severity = finding.get("severity", "Low")

        if severity in severity_counts:
            severity_counts[severity] += 1
        else:
            severity_counts["Low"] += 1

        score -= SEVERITY_WEIGHTS.get(severity, 0)

    score = max(score, 0)

    if score >= 80:
        level = "Low Risk"

    elif score >= 60:
        level = "Medium Risk"

    elif score >= 40:
        level = "High Risk"

    else:
        level = "Critical Risk"

    return {

        "score": score,

        "risk_level": level,

        "severity_counts": severity_counts

    }


def scan_code_full(code, filename=None):
    """
    Scan complete source code.

    Args:
        code: source text
        filename: optional source file name (attached to every finding)

    Line numbers are 1-based within this code blob only (not a merged project).
    """

    findings = []

    if code is None:
        code = ""

    lines = code.splitlines()

    for line_number, line in enumerate(lines, start=1):

        for rule_id, rule in RULES.items():

            if re.search(rule["pattern"], line, re.IGNORECASE):

                item = {

                    "rule_id": rule_id,

                    "issue": rule["name"],

                    "severity": rule["severity"],

                    "owasp": rule["owasp"],

                    "line": line_number,

                    "code": line.strip(),

                    "recommendation": rule["recommendation"]

                }

                if filename:
                    item["file"] = filename

                findings.append(item)

    risk = calculate_risk_score(findings)

    return {

        "findings": findings,

        "summary": {

            "total_findings": len(findings),

            "severity_counts": risk["severity_counts"]

        },

        "risk_score": {

            "score": risk["score"],

            "risk_level": risk["risk_level"]

        }

    }


def scan_multiple_sources(sources):
    """
    Scan many files independently so line numbers stay correct per file.

    Args:
        sources: list of dicts {"name": str, "code": str}
                 or list of (name, code) tuples

    Returns:
        Combined report with findings that each include "file" and local "line".
    """
    all_findings = []

    for src in sources or []:
        if isinstance(src, dict):
            name = src.get("name") or src.get("file") or "snippet"
            code = src.get("code") or src.get("content") or ""
        elif isinstance(src, (list, tuple)) and len(src) >= 2:
            name, code = src[0], src[1]
        else:
            continue

        if not str(code).strip():
            continue

        report = scan_code_full(code, filename=str(name))
        all_findings.extend(report.get("findings") or [])

    # Sort: Critical → High → Medium → Low, then by file, then line
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    all_findings.sort(
        key=lambda f: (
            order.get(f.get("severity", "Low"), 9),
            str(f.get("file") or ""),
            int(f.get("line") or 0),
        )
    )

    risk = calculate_risk_score(all_findings)

    return {
        "findings": all_findings,
        "summary": {
            "total_findings": len(all_findings),
            "severity_counts": risk["severity_counts"],
        },
        "risk_score": {
            "score": risk["score"],
            "risk_level": risk["risk_level"],
        },
    }
