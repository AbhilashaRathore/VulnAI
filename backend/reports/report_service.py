"""
Security report generator — pure Python PDF with professional typography.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Tuple


def _ensure_dir(folder: str) -> Path:
    path = Path(folder)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _ascii(text: Any, max_len: int = 200) -> str:
    if text is None:
        return ""
    s = str(text).replace("\r", " ").replace("\n", " ")
    s = re.sub(r"[^\x20-\x7E]", "?", s)
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s


def _wrap(text: str, width: int = 88) -> List[str]:
    words = text.split()
    if not words:
        return [""]
    rows: List[str] = []
    cur = words[0]
    for w in words[1:]:
        if len(cur) + 1 + len(w) <= width:
            cur = cur + " " + w
        else:
            rows.append(cur)
            cur = w
    rows.append(cur)
    return rows


# Style tags used by the PDF writer:
#   TITLE   — main document title (Helvetica-Bold, large)
#   H1      — section heading (Helvetica-Bold, medium)
#   H2      — finding title (Helvetica-Bold, small)
#   BODY    — normal text (Helvetica, small)
#   MUTED   — secondary labels (Helvetica, small)
#   SEP     — horizontal rule line

def build_report_entries(report: Any) -> List[Tuple[str, str]]:
    """Return list of (style, text) for the PDF/TXT writers."""
    findings: List[dict] = []
    exec_summary = ""
    risk_score: Dict[str, Any] = {}

    if isinstance(report, dict):
        findings = report.get("findings") or []
        if not isinstance(findings, list):
            findings = []
        summary = report.get("summary")
        if isinstance(summary, str):
            exec_summary = summary
        elif isinstance(summary, dict):
            exec_summary = str(summary)
        risk_score = report.get("risk_score") or {}
        if not isinstance(risk_score, dict):
            risk_score = {}
    elif isinstance(report, list):
        findings = report

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        sev = (f or {}).get("severity", "Low")
        if sev in counts:
            counts[sev] += 1
        else:
            counts["Low"] += 1

    score = risk_score.get("score", "N/A")
    level = risk_score.get("risk_level", "N/A")

    entries: List[Tuple[str, str]] = []
    entries.append(("TITLE", "VulnAI Security Analysis Report"))
    entries.append(("SEP", "=" * 60))
    entries.append(("BODY", "Generated: " + datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S") + " UTC"))
    entries.append(("BODY", "Total findings: " + str(len(findings))))
    entries.append(("BODY", "Risk score: " + str(score) + " / 100"))
    entries.append(("BODY", "Risk level: " + str(level)))
    entries.append((
        "BODY",
        "Severity counts: "
        + ", ".join(f"{k}={counts[k]}" for k in ("Critical", "High", "Medium", "Low")),
    ))
    entries.append(("SEP", "-" * 60))

    if exec_summary:
        entries.append(("H1", "Executive Summary"))
        for row in _wrap(_ascii(exec_summary, 2000), 88):
            entries.append(("BODY", row))
        entries.append(("SEP", "-" * 60))

    entries.append(("H1", "Detected Vulnerabilities"))

    if not findings:
        entries.append(("BODY", "No vulnerabilities detected."))
    else:
        for i, item in enumerate(findings, start=1):
            item = item or {}
            issue = _ascii(item.get("issue", "Unknown issue"), 80)
            entries.append(("H2", f"[{i}] {issue}"))
            entries.append(("MUTED", f"Severity : {_ascii(item.get('severity', '-'), 40)}"))
            if item.get("file"):
                entries.append(("MUTED", f"File     : {_ascii(item.get('file'), 100)}"))
            entries.append(("MUTED", f"Line     : {_ascii(item.get('line', '-'), 40)}"))
            if item.get("owasp"):
                entries.append(("MUTED", f"OWASP    : {_ascii(item.get('owasp'), 80)}"))
            if item.get("code"):
                entries.append(("BODY", f"Code     : {_ascii(item.get('code'), 180)}"))
            if item.get("recommendation"):
                entries.append(("BODY", f"Fix      : {_ascii(item.get('recommendation'), 180)}"))
            if item.get("reasoning"):
                why = _ascii(item.get("reasoning"), 800)
                for j, row in enumerate(_wrap(why, 80)):
                    prefix = "Why      : " if j == 0 else "           "
                    entries.append(("BODY", prefix + row))
            if item.get("secure_rewrite"):
                sec = _ascii(item.get("secure_rewrite"), 500)
                for j, row in enumerate(_wrap(sec, 80)):
                    prefix = "Secure   : " if j == 0 else "           "
                    entries.append(("BODY", prefix + row))
            entries.append(("BODY", ""))

    entries.append(("SEP", "-" * 60))
    entries.append(("MUTED", "End of report."))
    return entries


def build_report_lines(report: Any) -> List[str]:
    """Plain-text lines for .txt fallback."""
    return [text for _, text in build_report_entries(report)]


def _pdf_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


# Font metrics: style -> (font_resource, size, leading)
STYLE_SPEC = {
    "TITLE": ("F1", 16, 22),   # Helvetica-Bold
    "H1":    ("F1", 12, 16),   # Helvetica-Bold
    "H2":    ("F1", 11, 14),   # Helvetica-Bold
    "BODY":  ("F2", 10, 13),   # Helvetica
    "MUTED": ("F2", 9, 12),    # Helvetica smaller
    "SEP":   ("F2", 9, 12),
}


def write_pdf(filepath: Path, entries: List[Tuple[str, str]]) -> None:
    """Write a multi-page PDF with bold title/headings and regular body text."""
    page_width = 612
    page_height = 792
    margin = 48
    bottom = margin

    # Paginate with variable line heights
    pages: List[List[Tuple[str, str]]] = []
    current: List[Tuple[str, str]] = []
    y = page_height - margin

    for style, text in entries:
        _, _, leading = STYLE_SPEC.get(style, STYLE_SPEC["BODY"])
        if y - leading < bottom and current:
            pages.append(current)
            current = []
            y = page_height - margin
        current.append((style, text))
        y -= leading

    if current:
        pages.append(current)
    if not pages:
        pages = [[("BODY", "Empty report")]]

    content_streams: List[str] = []
    for page_entries in pages:
        y = page_height - margin
        parts = ["BT"]
        for style, text in page_entries:
            font, size, leading = STYLE_SPEC.get(style, STYLE_SPEC["BODY"])
            safe = _pdf_escape(_ascii(text, 120))
            parts.append(f"/{font} {size} Tf")
            parts.append(f"1 0 0 1 {margin} {y} Tm ({safe}) Tj")
            y -= leading
        parts.append("ET")
        content_streams.append("\n".join(parts) + "\n")

    objects: Dict[int, bytes] = {}
    objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"

    page_ids = []
    next_id = 3
    content_ids = []
    for stream in content_streams:
        page_id = next_id
        content_id = next_id + 1
        next_id += 2
        page_ids.append(page_id)
        content_ids.append(content_id)
        stream_bytes = stream.encode("latin-1", errors="replace")
        objects[content_id] = (
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
            + stream_bytes
            + b"endstream"
        )

    bold_id = next_id
    regular_id = next_id + 1
    next_id += 2
    objects[bold_id] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"
    objects[regular_id] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"

    for page_id, content_id in zip(page_ids, content_ids):
        objects[page_id] = (
            f"<< /Type /Page /Parent 2 0 R "
            f"/MediaBox [0 0 {page_width} {page_height}] "
            f"/Contents {content_id} 0 R "
            f"/Resources << /Font << /F1 {bold_id} 0 R /F2 {regular_id} 0 R >> >> >>"
        ).encode("latin-1")

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[2] = (
        f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("latin-1")
    )

    max_id = regular_id
    out = bytearray()
    out.extend(b"%PDF-1.4\n")
    offsets = {0: 0}

    for obj_id in range(1, max_id + 1):
        offsets[obj_id] = len(out)
        body = objects[obj_id]
        out.extend(f"{obj_id} 0 obj\n".encode("latin-1"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {max_id + 1}\n".encode("latin-1"))
    out.extend(b"0000000000 65535 f \n")
    for obj_id in range(1, max_id + 1):
        out.extend(f"{offsets[obj_id]:010d} 00000 n \n".encode("latin-1"))

    out.extend(
        (
            f"trailer\n<< /Size {max_id + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("latin-1")
    )

    filepath.write_bytes(bytes(out))


def generate_pdf_report(report: Any, output_folder: str = "reports") -> str:
    """Generate PDF + TXT report. Returns absolute path to the PDF file."""
    out_dir = _ensure_dir(output_folder)
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    pdf_path = out_dir / f"Security_Report_{timestamp}.pdf"
    txt_path = out_dir / f"Security_Report_{timestamp}.txt"

    entries = build_report_entries(report)
    txt_path.write_text("\n".join(text for _, text in entries), encoding="utf-8")

    try:
        write_pdf(pdf_path, entries)
        return str(pdf_path.resolve())
    except Exception as e:
        print("PDF generation error:", e)
        return str(txt_path.resolve())
