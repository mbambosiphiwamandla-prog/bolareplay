"""Report builders: text, JSON, Markdown and SARIF. Findings are masked."""

import json
from datetime import datetime, timezone

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 15, "low": 5}


def risk_score(findings, replay_result=None):
    """0-100 risk score from failed checks and replay coverage."""
    score = sum(SEVERITY_WEIGHT.get(f.severity, 0)
                for f in findings if not f.passed)
    if replay_result is not None and replay_result.coverage_pct >= 90:
        score += 10
    return min(100, score)


def build_report(target, findings, replay_result=None):
    return {
        "tool": "BOLAReplay",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "risk_score": risk_score(findings, replay_result),
        "findings": [
            {
                "check_id": f.check_id,
                "title": f.title,
                "status": "pass" if f.passed else "fail",
                "severity": f.severity,
                "owasp": f.owasp,
                "mitre": f.mitre,
                "evidence": f.evidence,
                "remediation": f.remediation,
            }
            for f in findings
        ],
        "replay": None if replay_result is None else {
            "duration_seconds": replay_result.duration_seconds,
            "accounts_created": replay_result.accounts_created,
            "total_requests": replay_result.total_requests,
            "successful_reads": replay_result.successful_reads,
            "unique_records": replay_result.unique_records,
            "population": replay_result.population,
            "coverage_pct": replay_result.coverage_pct,
            "blocked_responses": replay_result.blocked_responses,
            "throttled_responses": replay_result.throttled_responses,
            "requests_per_second": replay_result.requests_per_second,
            "full_harvest_seconds": replay_result.full_harvest_seconds,
            "data_types_exposed": replay_result.data_types,
            "headline": replay_result.headline(),
        },
    }


def render_text(report):
    lines = [
        "=" * 64,
        f"BOLAReplay report - {report['target']}",
        f"Generated {report['generated_at']}",
        f"RISK SCORE: {report['risk_score']}/100",
        "=" * 64,
        "",
        "CHECKS",
    ]
    for f in report["findings"]:
        mark = "PASS" if f["status"] == "pass" else "FAIL"
        lines.append(f"[{mark}] {f['check_id']} {f['title']} "
                     f"({f['severity']})")
        lines.append(f"       {f['owasp']} | MITRE {f['mitre']}")
        lines.append(f"       Evidence: {f['evidence']}")
        if f["status"] == "fail":
            lines.append(f"       Fix: {f['remediation']}")
        lines.append("")
    if report["replay"]:
        r = report["replay"]
        lines += [
            "D6-REPLAY",
            f"  {r['headline']}",
            f"  {r['total_requests']} requests "
            f"({r['requests_per_second']}/s), "
            f"{r['successful_reads']} reads, "
            f"{r['blocked_responses']} blocked, "
            f"{r['throttled_responses']} throttled",
            f"  Data types exposed: {', '.join(r['data_types_exposed']) or 'none'}",
        ]
    return "\n".join(lines)


def render_json(report):
    return json.dumps(report, indent=2)


def render_markdown(report):
    lines = [
        f"# BOLAReplay report - {report['target']}",
        "",
        f"Generated {report['generated_at']}  ",
        f"**Risk score: {report['risk_score']}/100**",
        "",
        "| Check | Result | Severity | OWASP | Evidence |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(
            f"| {f['check_id']} {f['title']} | {f['status'].upper()} "
            f"| {f['severity']} | {f['owasp']} | {f['evidence']} |")
    if report["replay"]:
        r = report["replay"]
        lines += [
            "",
            "## d6-replay",
            "",
            f"> {r['headline']}",
            "",
            f"- {r['total_requests']} requests at "
            f"{r['requests_per_second']}/s from {r['accounts_created']} "
            f"fake accounts",
            f"- {r['blocked_responses']} blocked (403), "
            f"{r['throttled_responses']} throttled (429)",
            f"- Data types exposed: {', '.join(r['data_types_exposed']) or 'none'}",
        ]
    return "\n".join(lines) + "\n"


def render_sarif(report):
    rules = [{
        "id": f["check_id"],
        "name": f["title"],
        "shortDescription": {"text": f["title"]},
        "fullDescription": {"text": f["owasp"]},
        "help": {"text": f["remediation"]},
    } for f in report["findings"]]
    results = [{
        "ruleId": f["check_id"],
        "level": "none" if f["status"] == "pass" else (
            "error" if f["severity"] in ("critical", "high") else "warning"),
        "message": {"text": f["evidence"]},
    } for f in report["findings"]]
    return json.dumps({
        "$schema": ("https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
                    "master/Schemata/sarif-schema-2.1.0.json"),
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "BOLAReplay",
                                "informationUri":
                                "https://github.com/mbambosiphiwamandla-prog/bolareplay",
                                "rules": rules}},
            "results": results,
        }],
    }, indent=2)
