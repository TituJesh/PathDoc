"""Render the same structured report as JSON, Markdown or terminal text."""

from io import StringIO
import json

from rich.console import Console
from rich import box
from rich.table import Table

from .models import Report


def json_report(report: Report) -> str:
    return json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=True)


def markdown_report(report: Report) -> str:
    # Escape untrusted server/target values where they appear in Markdown.
    def esc(value):
        return str(value).replace("\\", "\\\\").replace("`", "\\`").replace("|", "\\|").replace("\n", " ").replace("\r", " ")

    lines = ["# PathDoc diagnostic report", "", f"- Destination: `{esc(report.destination)}`", f"- Source: {esc(report.source)}", f"- Overall status: **{report.overall_status.value}**", f"- Diagnostic ID: `{report.diagnostic_id}`", f"- Timestamp: {report.timestamp.isoformat()}", "", "| Check | Status | Observation |", "| --- | --- | --- |"]
    for c in report.checks:
        lines.append(f"| {esc(c.check_id)} | {c.status.value} | {esc(c.explanation)} |")
    lines += ["", "## Check evidence", ""]
    for c in report.checks:
        lines += [f"### {esc(c.check_id)}", "", f"- Duration: {c.duration_ms} ms", f"- Error category: {esc(c.error_category or 'none')}", f"- Evidence references: {esc(', '.join(c.evidence) or 'none')}", "", "```json", json.dumps(c.observed, indent=2, ensure_ascii=True).replace("`", "\\u0060"), "```", ""]
    lines += ["", "## Findings", ""]
    for finding in report.findings:
        lines.append(f"- **{finding.classification.value}:** {esc(finding.summary)} {esc(finding.reasoning)} (Evidence: {esc(', '.join(finding.evidence_check_ids))})")
    lines += ["", "## Limitations", ""]
    limitations = [x for c in report.checks for x in c.limitations]
    lines += [f"- {esc(x)}" for x in limitations] or ["- No additional check limitations recorded."]
    lines += ["", "## Next actions", ""]
    lines += [f"- {esc(x)}" for x in report.recommended_next_actions] or ["- No additional action suggested."]
    return "\n".join(lines) + "\n"


def terminal_report(report: Report) -> str:
    buffer = StringIO()
    console = Console(file=buffer, force_terminal=False, color_system=None, width=100)
    console.print(f"PathDoc: {report.destination} - {report.overall_status.value}", markup=False)
    table = Table("Check", "Status", "Observation", "Error", box=box.ASCII)
    for check in report.checks:
        table.add_row(check.check_id, check.status.value, check.explanation, check.error_category or "-")
    console.print(table)
    for check in report.checks:
        if check.observed:
            console.print(f"{check.check_id} evidence: {json.dumps(check.observed, ensure_ascii=True)}", markup=False)
    for finding in report.findings:
        console.print(f"{finding.classification.value}: {finding.summary}", markup=False)
    return buffer.getvalue()
