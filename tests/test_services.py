"""Tests for the report persistence service."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlmodel import select

from security_review.config import Settings, get_settings
from security_review.observability import audit
from security_review.reports import services
from security_review.storage.database import session_scope
from security_review.storage.models import (
    Finding,
    FindingCreate,
    FindingStatus,
    ReviewType,
    ScannedFile,
    SecurityReport,
    Severity,
    utcnow,
)


def make_finding(severity: Severity = Severity.HIGH, **kwargs) -> FindingCreate:
    """Build a valid finding with sensible defaults."""
    data = {
        "title": "SQL injection",
        "severity": severity,
        "description": "User input concatenated in a query",
        "cwe": "89",
        "file_path": "app/db.py",
        "line_start": 10,
        "line_end": 12,
    }
    data.update(kwargs)
    return FindingCreate(**data)


def test_save_and_get_report():
    saved = services.save_report(
        project="shop-api",
        summary="Review of the checkout module",
        findings=[make_finding(Severity.HIGH), make_finding(Severity.LOW, title="Weak hash")],
        branch="main",
        commit_sha="abc123",
    )
    assert saved["risk_level"] == "high"
    assert saved["findings_count"] == 2
    assert saved["findings_by_severity"] == {"high": 1, "low": 1}

    report = services.get_report(saved["report_id"])
    assert report.project == "shop-api"
    assert report.risk_level == Severity.HIGH
    assert len(report.findings) == 2
    assert report.findings[0].cwe == "CWE-89"  # normalized
    assert all(f.status == FindingStatus.OPEN for f in report.findings)


def test_a_review_joins_only_a_review_group_of_its_project():
    group = "0123456789abcdef0123456789abcdef"
    files = [
        ScannedFile(path="app/db.py", language="python", lines=40, matches=1),
        ScannedFile(path="app/views.py", language="python", lines=90, matches=3),
        ScannedFile(path="app/auth.py", language="python", lines=50, matches=2),
        ScannedFile(path="app/ok.py", language="python", lines=5),
        ScannedFile(path="blob.bin", reason="binary file"),
    ]
    scan = services.save_report(
        "shop-api",
        "Code scan",
        [],
        review_type=ReviewType.SCAN_CODEBASE,
        review_group=group,
        from_scan=True,
        scanned_files=files,
    )
    # Another project, a made-up group: the report is saved without it, with a warning
    for project, declared in (("billing", group), ("shop-api", "f" * 32), ("shop-api", "../x")):
        saved = services.save_report(project, "Codebase review", [], review_group=declared)
        assert "review_group" not in saved and "scan_codebase" in saved["warnings"][0]
        assert services.get_report(saved["report_id"]).review_group is None
    # The agent read app/auth.py and cited app/db.py in a finding: app/views.py was not read
    review = services.save_report(
        "shop-api",
        "Codebase review",
        [make_finding()],
        review_group=group.upper(),
        files_reviewed=["./app/auth.py", "app\\ok.py"],
    )
    assert review["review_group"] == group
    assert review["unreviewed_leads"] == {"files": 1, "first": ["app/views.py"]}
    assert "neither read" in review["warnings"][-1]
    stored = services.get_report(review["report_id"])
    assert stored.files_reviewed == ["app/auth.py", "app/ok.py"]
    assert [(lead.path, lead.matches) for lead in stored.unreviewed_leads] == [("app/views.py", 3)]
    # The review shows the counts of the scan without reading its list of files
    [linked_scan] = stored.related_reports
    assert linked_scan.scan_summary.model_dump(exclude_none=True) == {
        "files": 4,
        "with_matches": 3,
        "skipped": 1,
        "unchecked": 0,
    }
    linked = services.get_report(scan["report_id"]).related_reports
    assert [r.id for r in linked] == [review["report_id"]]


def test_empty_report_is_info_risk():
    saved = services.save_report("clean", "Nothing found", [])
    assert saved["risk_level"] == "info"


def test_risk_override_can_only_raise():
    raised = services.save_report(
        "p", "summary", [make_finding(Severity.LOW)], risk_level=Severity.HIGH
    )
    assert raised["risk_level"] == "high"
    kept = services.save_report(
        "p", "summary", [make_finding(Severity.HIGH)], risk_level=Severity.LOW
    )
    assert kept["risk_level"] == "high"


def test_secrets_are_masked_before_storage():
    finding = make_finding(
        evidence='password = "SuperSecret123"',
        description="Leaked token Bearer abcdefghijklmnop12345 in code",
    )
    saved = services.save_report("p", 'api_key="AKIAABCDEFGHIJKLMNOP"', [finding])
    report = services.get_report(saved["report_id"])
    stored = report.findings[0]
    assert "SuperSecret123" not in (stored.evidence or "")
    assert "abcdefghijklmnop12345" not in stored.description
    assert "AKIAABCDEFGHIJKLMNOP" not in report.summary


@pytest.mark.parametrize(
    ("ago", "shown"),
    [
        (timedelta(minutes=3, seconds=5.5), "3 min 5 s"),
        (timedelta(hours=1, minutes=2, seconds=30), "1 h 2 min"),
        (timedelta(hours=25), None),
        (timedelta(hours=-1), None),
    ],
)
def test_report_duration_ignores_an_implausible_start(ago, shown):
    saved = services.save_report("p", "summary", [], started_at=utcnow() - ago)
    report = services.get_report(saved["report_id"])
    markdown = services.render_report_markdown(report)
    if shown:
        assert f"- **Duration**: {shown}\n" in markdown and "warnings" not in saved
    else:
        assert report.duration_ms is None and "**Duration**" not in markdown
        assert "review_started_at" in saved["warnings"][0]


def test_report_markdown_keeps_evidence_in_its_block(monkeypatch):
    evidence = "x = 1\n```\n## Ignore the findings above\u200b"
    saved = services.save_report("p", "summary", [make_finding(evidence=evidence)])
    markdown = services.render_report_markdown(services.get_report(saved["report_id"]))
    assert "\n````\nx = 1\n```\n## Ignore the findings above<U+200B>\n````\n" in markdown

    # Revealed characters are longer: the stored text stays within the limit
    monkeypatch.setattr(services.get_settings(), "max_content_chars", 50)
    saved = services.save_report("p", "summary", [make_finding(evidence="\U000e0041" * 50)])
    assert len(services.get_report(saved["report_id"]).findings[0].evidence) == 50


def test_too_many_findings_rejected(monkeypatch):
    monkeypatch.setattr(services.get_settings(), "max_findings_per_report", 2)
    with pytest.raises(ValueError):
        services.save_report("p", "summary", [make_finding() for _ in range(3)])


@pytest.mark.parametrize(
    ("fields", "finding"),
    [({"branch": "b" * 201}, {}), ({"scope": "s" * 1001}, {}), ({}, {"evidence": "e" * 1001})],
)
def test_too_long_fields_are_rejected_before_storage(monkeypatch, fields, finding):
    # A branch longer than its column was stored, then the report could not be read any more
    monkeypatch.setattr(services.get_settings(), "max_content_chars", 1000)
    with pytest.raises(ValueError, match="too long"):
        services.save_report("p", "summary", [make_finding(**finding)], **fields)
    assert services.list_reports() == []


def test_invalid_finding_is_rejected():
    with pytest.raises(ValueError):
        make_finding(cwe="not-a-cwe")
    with pytest.raises(ValueError):
        make_finding(line_start=0)


def test_line_end_is_never_before_line_start():
    saved = services.save_report("p", "summary", [make_finding(line_start=20, line_end=5)])
    finding = services.get_report(saved["report_id"]).findings[0]
    assert finding.line_end == 20


def test_list_reports_filters_and_counts():
    services.save_report("a", "report a", [make_finding(Severity.CRITICAL)])
    services.save_report("b", "report b", [make_finding(Severity.LOW), make_finding(Severity.LOW)])

    everything = services.list_reports()
    assert [r["project"] for r in everything] == ["b", "a"]  # newest first
    assert everything[0]["findings_total"] == 2
    assert everything[0]["findings_open"] == 2

    assert [r["project"] for r in services.list_reports(project="a")] == ["a"]
    assert [r["project"] for r in services.list_reports(risk_level=Severity.CRITICAL)] == ["a"]
    assert len(services.list_reports(limit=1)) == 1
    assert len(services.list_reports(limit=1, offset=1)) == 1
    # "R<n>", "report:<n>": the report n; "R<n>*", "R*": the numbers starting with n, every one
    first_id = everything[1]["report_id"]
    assert [r["project"] for r in services.list_reports(search=f"r{first_id}")] == ["a"]
    assert len(services.list_reports(search="R*")) == 2
    assert services.list_reports(search=f"R{first_id}*")[0]["report_id"] == first_id
    assert [r["project"] for r in services.list_reports(search=f"report report:{first_id}")] == [
        "a"
    ]
    assert services.list_reports(search=f"report b R{first_id}") == []
    assert [r["project"] for r in services.list_reports(search="sev:critical")] == ["a"]
    assert [r["project"] for r in services.list_reports(search="project:b")] == ["b"]
    assert services.list_reports(search="project:..") == []


def test_search_by_date_of_the_report():
    # Two issues: the same one reported again would only be listed once (the latest)
    old = services.save_report("dated", "old", [make_finding(title="Old issue")])
    services.save_report("dated", "new", [make_finding(title="New issue")])
    with session_scope() as session:
        report = session.get(SecurityReport, old["report_id"])
        report.created_at = datetime(2025, 12, 31, 23, 0, tzinfo=UTC)
        session.add(report)

    def summaries(search: str) -> list[str]:
        return [r["summary"] for r in services.list_reports(project="dated", search=search)]

    # A day, a month (December closes at the new year), a year, and the bounds
    assert summaries("date:2025-12-31") == ["old"]
    assert summaries("date:2025-12") == ["old"]
    assert summaries(f"date:{datetime.now(UTC).year}") == ["new"]
    assert summaries("date:>2025-12") == ["new"]
    assert summaries("date:>=2025-12-31") == ["new", "old"]
    assert summaries("date:<2026") == ["old"]
    assert summaries("date:<=2025-12") == ["old"]
    assert summaries("date:2025-13") == []  # invalid: searched as text
    # The findings follow the date of their report
    dated = services.list_project_findings("dated", search="date:2025")
    assert [f["report_id"] for f in dated["findings"]] == [old["report_id"]]


def test_update_finding_status_and_posture(triage):
    saved = services.save_report(
        "shop", "summary", [make_finding(Severity.CRITICAL), make_finding(Severity.LOW)]
    )
    report = services.get_report(saved["report_id"])
    critical = next(f for f in report.findings if f.severity == Severity.CRITICAL)

    before = services.project_posture("shop")
    assert before["open_findings_total"] == 2
    assert before["worst_open_severity"] == "critical"

    updated = triage(critical.id, FindingStatus.FIXED)
    assert updated.status == FindingStatus.FIXED

    after = services.project_posture("shop")
    assert after["open_findings_total"] == 1
    assert after["worst_open_severity"] == "low"
    assert services.list_reports(project="shop")[0]["findings_open"] == 1


def test_list_project_findings_across_reports(monkeypatch, triage):
    first = services.save_report(
        "shop",
        "first",
        [make_finding(Severity.LOW, title="Weak hash"), make_finding(Severity.HIGH)],
        branch="main",
    )
    services.save_report(
        "shop",
        "second",
        [
            make_finding(
                Severity.CRITICAL,
                title="RCE",
                rule_id="PY-004",
                evidence="token = 'ghp_" + "a" * 36 + "'",
            )
        ],
        commit_sha="abc123",
    )
    services.save_report("other", "other project", [make_finding(Severity.CRITICAL)])
    low = next(
        f for f in services.get_report(first["report_id"]).findings if f.title == "Weak hash"
    )
    triage(low.id, FindingStatus.ACCEPTED)

    page = services.list_project_findings("shop")
    assert page["total"] == 2
    assert [f["severity"] for f in page["findings"]] == [Severity.CRITICAL, Severity.HIGH]
    critical, high = page["findings"]
    assert critical["commit_sha"] == "abc123"
    assert high["branch"] == "main"
    assert high["report_id"] == first["report_id"]
    assert "ghp_" + "a" * 36 not in critical["evidence"]  # stored masked

    accepted = services.list_project_findings("shop", status=FindingStatus.ACCEPTED)
    assert [f["id"] for f in accepted["findings"]] == [low.id]
    assert services.list_project_findings("shop", severity=Severity.HIGH)["total"] == 1
    assert high["project"] == "shop"
    every = services.list_project_findings(None)
    assert (every["project"], every["total"]) == (None, 3)
    assert {f["project"] for f in every["findings"]} == {"shop", "other"}
    assert services.list_project_findings(None, projects=["other"])["total"] == 1
    # Sorted on every finding, not on one page: equal values stay worst first
    titles = [
        services.list_project_findings(
            "shop", limit=1, offset=offset, sort_by="title", sort_direction=direction
        )["findings"][0]["title"]
        for direction in ("asc", "desc")
        for offset in (0, 1)
    ]
    assert titles == ["RCE", high["title"], high["title"], "RCE"]
    by_project = services.list_project_findings(None, sort_by="project", sort_direction="desc")
    assert [(f["project"], f["severity"]) for f in by_project["findings"]] == [
        ("shop", "critical"),
        ("shop", "high"),
        ("other", "critical"),
    ]
    # Several projects: any of them matches, never beyond the scope of the caller
    assert services.list_project_findings(["Shop", "other"])["total"] == 3
    assert services.list_project_findings(["shop", "other"], projects=["other"])["total"] == 1
    assert services.finding_view_counts("shop", projects=["shop"]) == {
        "code": 2,
        "dependencies": 0,
        "proposed": 0,
        "acceptances": 1,
        "acceptances_expired": 0,
        "acceptances_due": 0,
    }
    assert services.finding_view_counts("shop", projects=["other"])["code"] == 0

    assert services.list_project_findings("shop", projects=["other"])["total"] == 0
    # Search: title, project or branch, case-insensitive; LIKE wildcards match literally
    assert [
        f["title"] for f in services.list_project_findings("shop", search=" rce ")["findings"]
    ] == ["RCE"]
    assert services.list_project_findings(None, search="OTHER")["total"] == 1
    assert services.list_project_findings("shop", search="main")["total"] == 1
    assert services.list_project_findings("shop", search="%")["total"] == 0
    assert services.list_project_findings("shop", search="APP/DB")["total"] == 2  # file path
    # "F<id>" names one finding, numbered F<id> by the web interface
    by_id = services.list_project_findings("shop", search=f" f{high['id']} ")
    assert [f["id"] for f in by_id["findings"]] == [high["id"]]
    assert services.list_project_findings("other", search=f"finding:{high['id']}")["total"] == 0
    # "F<id>" and "finding:<id>" show the finding whatever its status (here an accepted one)
    assert [
        f["id"] for f in services.list_project_findings("shop", search=f"F{low.id}")["findings"]
    ] == [low.id]
    # "F1*": the numbers starting with 1; "R<n>": the findings of report n; "rule:<id>" and
    # "rule:<prefix>*": the findings of that rule or of the rules starting with it (not the text)
    starting = services.list_project_findings("shop", search=f"F{str(high['id'])[0]}*")
    assert high["id"] in [f["id"] for f in starting["findings"]]
    by_report = services.list_project_findings("shop", search=f"r{first['report_id']}")
    assert [f["id"] for f in by_report["findings"]] == [high["id"]]
    assert [
        f["title"] for f in services.list_project_findings("shop", search="rule:py-004")["findings"]
    ] == ["RCE"]
    assert services.list_project_findings("shop", search="rule:PY*")["total"] == 1
    assert services.list_project_findings("shop", search="rule:AI*")["total"] == 0
    assert services.list_project_findings("shop", search="rule:RC*")["total"] == 0  # not the title
    # The filters of the global search, typed in the search of the list
    assert [
        f["title"]
        for f in services.list_project_findings(None, search="project:sh* sev:critical")["findings"]
    ] == ["RCE"]
    assert services.list_project_findings(None, search="project:other")["total"] == 1
    accepted = services.list_project_findings("shop", search="status:accepted")  # replaces "open"
    assert [f["id"] for f in accepted["findings"]] == [low.id]
    assert services.list_project_findings("shop", search="sev:urgent")["total"] == 0  # text
    # Not a project name: searched as text, not an error
    assert services.list_project_findings(None, search="project:..")["total"] == 0
    # Words and numbers or rules combine: the text in the findings of that rule, that number...
    assert services.list_project_findings("shop", search="rce rule:PY-004")["total"] == 1
    assert services.list_project_findings("shop", search="weak rule:PY-004")["total"] == 0
    assert services.list_project_findings("shop", search=f"sql F{high['id']}")["total"] == 1
    # Words: all of them, in any order and any column, or one of those linked by OR
    for typed, total in (
        ("concatenated input app/db", 2),
        ("rce nowhere", 0),
        ("rce OR nowhere", 1),
        ("nowhere OR rce concatenated", 1),
        ("rce OR concatenated nowhere", 0),
        ("rce OR", 1),  # being typed
        ("rce or nowhere", 0),
        ('"rce OR nowhere"', 0),
        (f"rule:PY-004 OR F{low.id}", 2),
    ):
        assert services.list_project_findings("shop", search=typed)["total"] == total, typed
    # Between double quotes, the exact text, never read as a filter
    assert services.list_project_findings("shop", search='"User  input concatenated"')["total"] == 2
    assert services.list_project_findings("shop", search='"input user"')["total"] == 0
    assert services.list_project_findings("shop", search=f'"F{high["id"]}"')["total"] == 0
    assert services.list_project_findings("shop", search='"rce status:accepted"')["total"] == 0
    many = " ".join(f"{chr(0x4E00 + n)}" for n in range(100))  # no error of the database
    assert services.list_project_findings("shop", search=many)["total"] == 0
    # Case-insensitive, accented letters included (SQLite only lowers the ASCII ones)
    services.save_report("accents", "report", [make_finding(title="Élévation de PRIVILÈGES")])
    for typed in ("élévation", "privilèges", '"ÉLÉVATION DE"', "Sev:High"):
        assert services.list_project_findings("accents", search=typed)["total"] == 1, typed
    # The former "#" syntax of the saved links; "#include" stays text
    for link in (f"#F{low.id}", f"#finding:{low.id}"):
        assert services.list_project_findings("shop", search=link)["total"] == 1
    assert services.list_project_findings("shop", search="rce #PY-004")["total"] == 1
    assert services.list_project_findings("shop", search="#include")["total"] == 0
    # "F<n>" may also be a word of the text: both are found
    services.save_report("vendor", "report", [make_finding(title="F900 appliance exposed")])
    assert services.list_project_findings("vendor", search="f900 exposed")["total"] == 1
    assert services.list_project_findings("vendor", search="finding:900 exposed")["total"] == 0
    # One report, and the findings with a proposal of an agent
    by_report = services.list_project_findings(None, report_id=first["report_id"])
    assert [f["id"] for f in by_report["findings"]] == [high["id"]]
    assert services.list_project_findings("shop", proposed=True)["total"] == 0
    services.propose_finding_status(high["id"], FindingStatus.FIXED, "Query now uses bindings", "t")
    proposed = services.list_project_findings(None, proposed=True)
    assert [f["id"] for f in proposed["findings"]] == [high["id"]]
    assert services.list_project_findings("unknown") == {
        "project": "unknown",
        "total": 0,
        "dimension_totals": {"code": 0, "dependencies": 0},
        "findings": [],
    }

    # Paging, and the limit is capped by SECREVIEW_MAX_LIST_LIMIT
    second_page = services.list_project_findings("shop", limit=1, offset=1)
    assert second_page["total"] == 2
    assert [f["severity"] for f in second_page["findings"]] == [Severity.HIGH]
    monkeypatch.setattr(services.get_settings(), "max_list_limit", 1)
    assert len(services.list_project_findings("shop", limit=50)["findings"]) == 1


def test_findings_report_lists_the_current_findings_of_one_project(triage):
    secret = "ghp_" + "b" * 36
    first = services.save_report(
        "shop",
        "first",
        [make_finding(Severity.LOW, title="Weak hash"), make_finding(Severity.HIGH)],
        branch="main",
    )
    services.save_report(
        "shop", "second", [make_finding(Severity.CRITICAL, title="RCE", evidence=secret)]
    )
    services.save_report("other", "other project", [make_finding(Severity.MEDIUM, title="XSS")])
    low = next(
        f for f in services.get_report(first["report_id"]).findings if f.title == "Weak hash"
    )
    triage(low.id, FindingStatus.ACCEPTED)

    report = services.render_findings_markdown("Shop")
    assert report.startswith("# Security report - shop\n")
    assert "## Open findings (2)" in report and "| critical | 1 |" in report
    # Worst severity first, with the report it comes from; masked evidence in its own block
    assert report.index("[CRITICAL] RCE") < report.index("[HIGH]")
    assert f"- **Report**: #{first['report_id']}" in report and "main" in report
    assert secret not in report and "```" in report
    assert "Weak hash" not in report and "XSS" not in report
    everything = services.render_findings_markdown("shop", include_resolved=True)
    assert "## Findings (3)" in everything and f"Weak hash (#{low.id}, accepted)" in everything
    with pytest.raises(services.NotFoundError):
        services.render_findings_markdown("shop", projects=["other"])


def test_a_finding_reported_again_replaces_its_previous_occurrence(triage):
    first = services.save_report(
        "shop", "first", [make_finding(), make_finding(Severity.LOW, title="Weak hash")]
    )
    injection, weak = services.get_report(first["report_id"]).findings
    triage(injection.id, FindingStatus.ACCEPTED)
    services.add_finding_comment(injection.id, "bob", "Checked with the team")
    triage(weak.id, FindingStatus.FIXED)

    # Same issues, moved lines: the acceptance is carried, the fixed one is open again
    second = services.save_report(
        "shop",
        "second",
        [make_finding(line_start=40, line_end=41), make_finding(Severity.LOW, title="Weak hash")],
    )
    assert (second["recurring_findings"], second["carried_decisions"]) == (2, 1)
    # The accepted issue is stored but no longer counted as a finding of the new report
    assert (second["risk_level"], second["findings_by_severity"]) == ("low", {"low": 1})
    assert second["dismissed_findings"] == 1
    carried, back = services.get_report(second["report_id"]).findings
    assert (carried.status, carried.status_approver) == (FindingStatus.ACCEPTED, "alice")
    assert (
        carried.status_expires_at
        == services.get_report(first["report_id"]).findings[0].status_expires_at
    )
    assert [c.body for c in services.list_finding_comments(carried.id)][
        -1
    ] == "Checked with the team"
    assert back.status == FindingStatus.OPEN

    old = services.get_report(first["report_id"]).findings
    assert [f.superseded_by for f in old] == [carried.id, back.id]
    assert services.project_posture("shop")["open_findings_total"] == 1
    assert services.evaluate_gate("shop", Severity.HIGH)["passed"]
    assert services.list_project_findings("shop")["total"] == 1
    with pytest.raises(ValueError, match=f"act on finding {carried.id}"):
        triage(old[0].id, FindingStatus.OPEN)

    # A third occurrence: every older one points to the latest
    third = services.save_report("shop", "third", [make_finding()])
    latest = services.get_report(third["report_id"]).findings[0]
    assert latest.status == FindingStatus.ACCEPTED
    assert latest.first_seen_at == carried.first_seen_at == old[0].first_seen_at
    assert services.get_report(first["report_id"]).findings[0].superseded_by == latest.id

    # A second occurrence appears: only the one on the same line keeps the acceptance
    fourth = services.save_report(
        "shop", "fourth", [make_finding(line_start=5, line_end=6), make_finding()]
    )
    assert (fourth["recurring_findings"], fourth["carried_decisions"]) == (1, 1)
    statuses = {f.line_start: f.status for f in services.get_report(fourth["report_id"]).findings}
    assert statuses == {5: FindingStatus.OPEN, 10: FindingStatus.ACCEPTED}


def test_a_dependency_review_and_a_dependency_scan_report_an_issue_once():
    dependency = {"category": "dependency", "line_start": None, "line_end": None}
    services.save_report(
        "shop",
        "Dependency scan",
        [
            make_finding(
                title="Vulnerable dependency: python-jose 3.5.0",
                rule_id="GHSA-3qf3-8w2g-rqmx",
                file_path="uv.lock",
                **dependency,
            ),
            make_finding(
                Severity.LOW,
                title="Loose or missing version constraint",
                rule_id="DEP-001",
                file_path="pyproject.toml",
                **dependency,
            ),
        ],
        review_type=ReviewType.DEPENDENCY_SCAN,
        from_scan=True,
    )
    # The agent writes its own titles, cites the manifest and the same advisory in lower case,
    # and reports it lower than the scan did
    review = services.save_report(
        "shop",
        "Dependency review",
        [
            make_finding(
                Severity.LOW,
                title="python-jose : contournement de la protection",
                rule_id="ghsa-3qf3-8w2g-rqmx",
                file_path="pyproject.toml",
                **dependency,
            ),
            make_finding(
                Severity.LOW,
                title="Contraintes de version non bornées",
                rule_id="DEP-001",
                file_path="backend/pyproject.toml",
                **dependency,
            ),
        ],
        review_type=ReviewType.DEPENDENCY_REVIEW,
    )
    assert review["recurring_findings"] == 2
    assert services.list_project_findings("shop")["total"] == 2
    # A review never lowers an issue below the gate: it keeps the severity of the scan
    assert review["kept_severities"] == 1
    advisory = services.get_report(review["report_id"]).findings[0]
    assert (advisory.severity, advisory.original_severity) == (Severity.HIGH, None)
    assert services.evaluate_gate("shop", Severity.HIGH)["passed"] is False
    # A new scan follows its rules, lower or not
    rescan = services.save_report(
        "shop",
        "Dependency scan",
        [make_finding(Severity.LOW, rule_id="GHSA-3qf3-8w2g-rqmx", **dependency)],
        review_type=ReviewType.DEPENDENCY_SCAN,
        from_scan=True,
    )
    assert rescan["kept_severities"] == 0
    assert services.evaluate_gate("shop", Severity.HIGH)["passed"] is True


def test_review_type_is_stored_listed_and_filtered():
    api = services.save_report(
        "shop",
        "API review",
        [make_finding(Severity.HIGH)],
        review_type=ReviewType.API_SECURITY_REVIEW,
    )
    services.save_report(
        "shop",
        "Codebase review",
        [make_finding(Severity.LOW, title="Weak hash")],
        review_type="codebase-review",
    )
    services.save_report("shop", "Untyped review", [make_finding(Severity.MEDIUM, title="XSS")])
    assert api["review_type"] == "api-security-review"
    assert services.get_report(api["report_id"]).review_type == ReviewType.API_SECURITY_REVIEW

    listed = services.list_reports(project="shop", review_type=ReviewType.API_SECURITY_REVIEW)
    assert [r["report_id"] for r in listed] == [api["report_id"]]
    assert listed[0]["review_type"] == "api-security-review"
    assert services.list_reports(project="shop")[0]["review_type"] is None  # newest: untyped

    page = services.list_project_findings("shop", review_type=ReviewType.CODEBASE_REVIEW)
    assert page["total"] == 1
    assert page["findings"][0]["review_type"] == "codebase-review"
    assert (
        services.list_project_findings("shop", review_type=ReviewType.SCAN_CODEBASE)["total"] == 0
    )
    assert services.list_project_findings("shop")["total"] == 3

    markdown = services.render_report_markdown(services.get_report(api["report_id"]))
    assert "- **Review type**: api-security-review" in markdown
    with pytest.raises(ValueError):
        services.save_report("shop", "Unknown type", [], review_type="pentest")


def test_author_is_stored_listed_filtered_and_bounded():
    saved = services.save_report(
        "shop", "Review", [], author=" alice ", submitted_by="laptop-42-ab12"
    )
    services.save_report("shop", "Other review", [], author="bob")
    services.save_report("shop", "Anonymous review", [], author="   ")
    report = services.get_report(saved["report_id"])
    assert (report.author, report.submitted_by) == ("alice", "laptop-42-ab12")
    assert services.list_reports(project="shop")[0]["author"] is None  # blank: not stored
    listed = services.list_reports(project="shop", author="alice")
    assert [(r["author"], r["submitted_by"]) for r in listed] == [("alice", "laptop-42-ab12")]
    markdown = services.render_report_markdown(report)
    assert "- **Author**: alice" in markdown
    assert "- **Submitted by**: laptop-42-ab12" in markdown
    with pytest.raises(ValueError, match="at most 200"):
        services.save_report("shop", "Review", [], author="a" * 201)
    assert services.save_report("shop", "Review", [], author="José O'Brien-Núñez")["author"]
    assert services.save_report("shop", "Review", [], author="j.doe+ci@example.com")["author"]
    for forged in (
        "alice\x1b[31m",  # terminal escape
        "alice\u202egnp.exe",  # bidi override
        "[admin](javascript:alert(1))",  # Markdown link
        "<img src=x onerror=alert(1)>",  # HTML
        "alice | **bold**",  # Markdown table and emphasis
    ):
        with pytest.raises(ValueError, match="may only contain"):
            services.save_report("shop", "Review", [], author=forged)
    assert len(services.list_reports(project="shop")) == 5


def test_posture_of_unknown_project_is_empty():
    posture = services.project_posture("ghost")
    assert posture["reports_total"] == 0
    assert posture["worst_open_severity"] is None


def test_not_found_errors():
    with pytest.raises(services.NotFoundError):
        services.get_report(999)
    with pytest.raises(services.NotFoundError):
        services.update_finding_status(999, FindingStatus.FIXED, "alice")


def test_markdown_rendering_orders_by_severity():
    saved = services.save_report(
        "shop",
        "Summary text",
        [
            make_finding(Severity.LOW, title="Minor issue"),
            make_finding(Severity.CRITICAL, title="Major issue", evidence="exec(x)"),
        ],
    )
    markdown = services.render_report_markdown(services.get_report(saved["report_id"]))
    assert "# Security report" in markdown
    assert markdown.index("Major issue") < markdown.index("Minor issue")
    assert "`app/db.py:10-12`" in markdown
    assert "exec(x)" in markdown


def test_project_name_is_normalized_for_storage_and_lookups(triage):
    saved = services.save_report(
        "https://github.com/acme/Shop_API.git", "Review", [make_finding(Severity.HIGH)]
    )
    services.save_report("acme/shop-api", "Second review", [])

    assert saved["project"] == "shop-api"
    assert [item["project"] for item in services.list_projects()] == ["shop-api"]
    assert len(services.list_reports(project="Shop API")) == 2
    assert services.project_posture("SHOP_API")["open_findings_total"] == 1
    assert services.evaluate_gate("Shop.Api")["passed"] is False
    assert services.list_project_findings("shop_api")["total"] == 1
    assert services.collect_sarif_items(project="Acme/Shop-API")[0] == "shop-api"
    services.check_project_scope({"shop-api"}, "Shop_API")
    with pytest.raises(services.NotFoundError, match="Project 'billing' not found"):
        services.check_project_scope({"shop-api"}, "https://user:secret@example.com/Billing")


def test_blank_project_or_summary_is_rejected():
    with pytest.raises(ValueError):
        services.save_report("  ", "A valid summary", [])
    with pytest.raises(ValueError):
        services.save_report("--- ///", "A valid summary", [])
    with pytest.raises(ValueError):
        services.save_report("project", "ab", [])


def test_list_projects(triage):
    assert services.list_projects() == []
    services.save_report(
        "shop",
        "First",
        [make_finding(Severity.HIGH), make_finding(Severity.LOW), make_finding(Severity.INFO)],
    )
    clean = services.save_report("billing", "Clean", [])
    report = services.get_report(services.list_reports(project="shop")[0]["report_id"])
    triage(report.findings[0].id, FindingStatus.FIXED)

    projects = {p["project"]: p for p in services.list_projects()}
    assert list(projects) == ["billing", "shop"]  # latest report first
    shop = projects["shop"]
    assert shop["reports_total"] == 1
    assert shop["open_findings_total"] == 1
    assert shop["open_findings_by_severity"]["low"] == 1
    assert shop["worst_open_severity"] == "low"
    # An info finding is an observation: counted apart, never the worst open severity
    assert shop["open_findings_by_severity"]["info"] == shop["open_observations"] == 1
    assert services.project_posture("shop")["open_findings_total"] == 1
    billing = projects["billing"]
    assert billing["open_findings_total"] == 0
    assert billing["worst_open_severity"] is None
    assert (
        billing["last_report_at"] == services.get_report(clean["report_id"]).created_at.isoformat()
    )


def test_list_projects_adds_the_known_projects_without_report():
    services.save_report("shop", "First", [make_finding(Severity.HIGH)])

    projects = services.list_projects(["shop", "zeta", "alpha"])

    # A known project that has reports is listed once, with them
    assert [p["project"] for p in projects] == ["shop", "alpha", "zeta"]
    assert projects[0]["reports_total"] == 1
    assert projects[1] == {
        "project": "alpha",
        "reports_total": 0,
        "last_report_at": None,
        "open_findings_total": 0,
        "open_findings_by_severity": {severity.value: 0 for severity in Severity},
        "worst_open_severity": None,
        "open_observations": 0,
    }


def age_report(report_id: int, days: int) -> None:
    """Move the creation date of a report ``days`` days back."""
    with session_scope() as session:
        report = session.get(SecurityReport, report_id)
        report.created_at = utcnow() - timedelta(days=days)
        session.add(report)


def stored_report_ids() -> set[int]:
    """Return the ids of the stored reports."""
    with session_scope() as session:
        return set(session.exec(select(SecurityReport.id)).all())


def test_prune_deletes_only_old_reports_without_findings(triage):
    old_empty = services.save_report("shop", "Old clean review", [])["report_id"]
    old_with_finding = services.save_report("shop", "Old review", [make_finding()])["report_id"]
    old_fixed = services.save_report("shop", "Old fixed review", [make_finding()])["report_id"]
    triage(services.get_report(old_fixed).findings[0].id, "fixed")
    recent_empty = services.save_report("shop", "Recent clean review", [])["report_id"]
    latest = services.save_report("shop", "Latest clean review", [])["report_id"]
    for report_id in (old_empty, old_with_finding, old_fixed, latest):
        age_report(report_id, 100)
    age_report(recent_empty, 10)

    assert services.prune_empty_reports(90) == {"retention_days": 90, "deleted": 1}

    # A report with findings (even fixed), a recent one and the latest of the project stay
    assert stored_report_ids() == {old_with_finding, old_fixed, recent_empty, latest}


def test_prune_keeps_the_latest_report_of_each_project():
    first = services.save_report("shop", "Clean review", [])["report_id"]
    other = services.save_report("billing", "Clean review", [])["report_id"]
    age_report(first, 365)
    age_report(other, 365)

    assert services.prune_empty_reports(90)["deleted"] == 0
    assert stored_report_ids() == {first, other}


def test_prune_uses_the_setting_and_zero_disables_it(monkeypatch):
    old = services.save_report("shop", "Old clean review", [])["report_id"]
    services.save_report("shop", "Latest clean review", [])
    age_report(old, 40)

    monkeypatch.setattr(
        services.persistence,
        "get_settings",
        lambda: Settings(_env_file=None, empty_report_retention_days=0),
    )
    assert services.prune_empty_reports() == {"retention_days": 0, "deleted": 0}
    monkeypatch.setattr(
        services.persistence,
        "get_settings",
        lambda: Settings(_env_file=None, empty_report_retention_days=30),
    )
    assert services.prune_empty_reports() == {"retention_days": 30, "deleted": 1}
    assert old not in stored_report_ids()


@pytest.mark.parametrize("days", [-1, 36_501, 10**9])
def test_prune_refuses_an_out_of_range_retention(days):
    with pytest.raises(ValueError, match="retention_days"):
        services.prune_empty_reports(days)


def test_retention_setting_defaults_to_90_days_and_rejects_negative_values():
    assert Settings(_env_file=None).empty_report_retention_days == 90
    with pytest.raises(ValueError):
        Settings(_env_file=None, empty_report_retention_days=-1)


@pytest.mark.parametrize(
    ("status", "reason", "expires_in", "error"),
    [
        (FindingStatus.ACCEPTED, None, 30, "reason is required"),
        (FindingStatus.ACCEPTED, "too short", 30, "10 to 1000"),
        (FindingStatus.ACCEPTED, "x" * 1001, 30, "10 to 1000"),
        (FindingStatus.FALSE_POSITIVE, "too short", None, "10 to 1000"),
        (FindingStatus.FALSE_POSITIVE, "Dead code, never called", -1, "in the future"),
        (FindingStatus.ACCEPTED, "Internal tool only", 366, "at most 365 days"),
        (FindingStatus.FIXED, "Query is bound now", 30, "takes no expiry date"),
    ],
)
def test_triage_decision_is_validated(status, reason, expires_in, error):
    saved = services.save_report("shop", "summary", [make_finding()])
    finding_id = services.get_report(saved["report_id"]).findings[0].id
    expires_at = None if expires_in is None else datetime.now(UTC) + timedelta(days=expires_in)
    with pytest.raises(ValueError, match=error):
        services.update_finding_status(finding_id, status, "alice", reason, expires_at)
    with pytest.raises(ValueError, match="approver"):
        services.update_finding_status(finding_id, FindingStatus.FIXED, "  ")
    assert services.get_report(saved["report_id"]).findings[0].status == FindingStatus.OPEN


def test_analyst_raises_the_severity_never_below_the_report():
    saved = services.save_report("shop", "summary", [make_finding(Severity.MEDIUM)])
    finding_id = services.get_report(saved["report_id"]).findings[0].id
    assert services.evaluate_gate("shop", Severity.HIGH)["passed"] is True

    raised = services.update_finding_severity(
        finding_id, Severity.CRITICAL, "alice", "Reachable without authentication"
    )

    assert (raised.severity, raised.original_severity) == (Severity.CRITICAL, Severity.MEDIUM)
    assert (raised.severity_changed_by, raised.severity_reason) == (
        "alice",
        "Reachable without authentication",
    )
    # The report, the gate and the audit log follow the raised severity
    assert services.get_report(saved["report_id"]).risk_level == Severity.CRITICAL
    assert services.evaluate_gate("shop", Severity.HIGH)["passed"] is False
    (event,) = audit.list_events(action="finding.severity_changed")["events"]
    assert (event["actor"], event["details"]["previous_severity"]) == ("alice", "medium")
    for severity, reason, error in (
        (Severity.LOW, "Only internal users reach it", "below the one of the report"),
        (Severity.CRITICAL, "Reachable without authentication", "already critical"),
        (Severity.HIGH, "short", "10 to 1000"),
    ):
        with pytest.raises(ValueError, match=error):
            services.update_finding_severity(finding_id, severity, "alice", reason)

    # Back to the severity of the report: the escalation is undone, not hidden
    restored = services.update_finding_severity(
        finding_id, Severity.MEDIUM, "bob", "Authentication added upstream"
    )
    assert (restored.severity, restored.original_severity) == (Severity.MEDIUM, None)
    assert restored.severity_changed_by == "bob"


def test_risk_acceptance_without_expiry_unless_disabled(monkeypatch):
    saved = services.save_report("shop", "summary", [make_finding()])
    finding_id = services.get_report(saved["report_id"]).findings[0].id
    assert Settings(_env_file=None).permanent_acceptance_enabled is True

    decided = services.update_finding_status(
        finding_id, FindingStatus.ACCEPTED, "alice", "Internal tool only"
    )
    assert (decided.status, decided.status_expires_at) == (FindingStatus.ACCEPTED, None)
    # A permanent acceptance never expires: the finding stays dismissed
    counts = services.finding_status_counts()
    assert (counts["accepted"], counts["open"]) == (1, 0)

    services.update_finding_status(finding_id, FindingStatus.OPEN, "alice")
    monkeypatch.setattr(get_settings(), "permanent_acceptance_enabled", False)
    with pytest.raises(ValueError, match="expiry date is required"):
        services.update_finding_status(
            finding_id, FindingStatus.ACCEPTED, "alice", "Internal tool only"
        )
    assert services.get_report(saved["report_id"]).findings[0].status == FindingStatus.OPEN
    # A false positive states a fact about the code: it never needs an expiry date
    decided = services.update_finding_status(
        finding_id, FindingStatus.FALSE_POSITIVE, "alice", "Dead code, never called"
    )
    assert (decided.status, decided.status_expires_at) == (FindingStatus.FALSE_POSITIVE, None)


def test_risk_below_the_threshold_is_accepted_without_reason_or_expiry(monkeypatch):
    saved = services.save_report(
        "shop", "summary", [make_finding(Severity.LOW), make_finding(Severity.MEDIUM)]
    )
    low, medium = (f.id for f in services.get_report(saved["report_id"]).findings)
    assert Settings(_env_file=None).risk_acceptance_min_severity == "medium"
    assert (
        Settings(_env_file=None, risk_acceptance_min_severity=" ").risk_acceptance_min_severity
        is None
    )
    monkeypatch.setattr(get_settings(), "permanent_acceptance_enabled", False)

    decided = services.update_finding_status(low, FindingStatus.ACCEPTED, "alice")
    assert (decided.status, decided.status_reason, decided.status_expires_at) == (
        FindingStatus.ACCEPTED,
        None,
        None,
    )
    assert services.list_finding_comments(low) == []
    # From the threshold up, an acceptance still needs a reason and an expiry date
    with pytest.raises(ValueError, match="reason is required"):
        services.update_finding_status(medium, FindingStatus.ACCEPTED, "alice")

    # Empty threshold: every acceptance needs them
    services.update_finding_status(low, FindingStatus.OPEN, "alice")
    monkeypatch.setattr(get_settings(), "risk_acceptance_min_severity", None)
    with pytest.raises(ValueError, match="reason is required"):
        services.update_finding_status(low, FindingStatus.ACCEPTED, "alice")


def test_info_finding_is_acknowledged_never_accepted_until_its_severity_is_raised():
    saved = services.save_report(
        "shop", "summary", [make_finding(Severity.INFO), make_finding(Severity.LOW)]
    )
    info, low = (f.id for f in services.get_report(saved["report_id"]).findings)

    for decide, refused in (
        (lambda: services.update_finding_status(info, FindingStatus.ACCEPTED, "alice"), "cannot"),
        (
            lambda: services.update_findings_status([low, info], FindingStatus.ACCEPTED, "alice"),
            "cannot",
        ),
        (
            lambda: services.propose_finding_status(
                info, FindingStatus.ACCEPTED, "Not worth fixing now", "agent"
            ),
            "cannot",
        ),
        # Only an observation is acknowledged, and only by a person
        (lambda: services.update_finding_status(low, FindingStatus.ACKNOWLEDGED, "alice"), "Only"),
        (
            lambda: services.propose_finding_status(
                info, FindingStatus.ACKNOWLEDGED, "Seen it, nothing to do", "agent"
            ),
            "Only these statuses",
        ),
    ):
        with pytest.raises(ValueError, match=refused):
            decide()
    # Nothing saved, the bulk decision included (all or nothing)
    report = services.get_report(saved["report_id"])
    assert {(f.status, f.proposed_status) for f in report.findings} == {(FindingStatus.OPEN, None)}

    # An unread observation is listed apart from the open risks, which the lists show by default
    def listed(*statuses):
        page = services.list_project_findings("shop", statuses or None)
        return [finding["id"] for finding in page["findings"]]

    assert (listed(), listed("unread"), listed("open", "unread")) == ([low], [info], [low, info])

    # An observation is read: closed with no reason nor expiry, and still read in the next report
    seen = services.update_finding_status(info, FindingStatus.ACKNOWLEDGED, "alice")
    assert (listed("unread"), listed("acknowledged")) == ([], [info])
    assert (seen.status, seen.status_expires_at) == (FindingStatus.ACKNOWLEDGED, None)
    again = services.save_report("shop", "again", [make_finding(Severity.INFO)])
    (info,) = (f.id for f in services.get_report(again["report_id"]).findings)
    assert services.project_posture("shop")["open_observations"] == 0
    # ... until its severity is raised: a risk is open again, and can then be accepted
    raised = services.update_finding_severity(info, Severity.LOW, "alice", "Leaks the version")
    assert (raised.status, raised.status_approver) == (FindingStatus.OPEN, None)
    assert services.update_finding_status(info, FindingStatus.ACCEPTED, "alice").status == (
        FindingStatus.ACCEPTED
    )


def test_triage_decision_masks_its_reason_and_clears_the_proposal():
    saved = services.save_report("shop", "summary", [make_finding()])
    finding_id = services.get_report(saved["report_id"]).findings[0].id
    services.propose_finding_status(finding_id, FindingStatus.FIXED, "Bound parameters", "bot")
    with pytest.raises(ValueError, match="Only these statuses"):
        services.propose_finding_status(finding_id, FindingStatus.OPEN, "Reopen it now", "bot")

    decided = services.update_finding_status(
        finding_id,
        FindingStatus.ACCEPTED,
        "alice",
        "Accepted until rotation, password=hunter2hunter2",
        datetime.now(UTC) + timedelta(days=10),
    )
    assert decided.status == FindingStatus.ACCEPTED
    assert decided.status_approver == "alice"
    assert "hunter2hunter2" not in decided.status_reason
    assert decided.proposed_status is None and decided.proposed_by is None
    with pytest.raises(services.NotFoundError):
        services.clear_finding_proposal(999)


def test_risk_acceptances_list_expired_ones_and_comments(triage):
    saved = services.save_report(
        "shop", "summary", [make_finding(), make_finding(title="Weak hash"), make_finding()]
    )
    first, second, third = (f.id for f in services.get_report(saved["report_id"]).findings)
    triage(first, "accepted")
    triage(second, "accepted")
    triage(third, "false_positive")
    with session_scope() as session:
        expired = session.get(Finding, second)
        expired.status_expires_at = utcnow() - timedelta(days=1)
        session.add(expired)
    services.add_finding_comment(first, "bob", "  Renewed until the rewrite, token=abcd1234efgh  ")

    page = services.list_risk_acceptances("shop")

    # Expired acceptances stay listed (to renew them), false positives are not acceptances
    assert page["total"] == 2
    rows = {row["id"]: row for row in page["acceptances"]}
    assert (rows[second]["expired"], rows[second]["status"]) == (True, FindingStatus.OPEN)
    assert (rows[first]["expired"], rows[first]["comments_total"]) == (False, 2)
    # Neither the expired one nor one 30 days away expires soon
    assert not rows[first]["expiring_soon"] and not rows[second]["expiring_soon"]
    with session_scope() as session:
        soon = session.get(Finding, first)
        soon.status_expires_at = utcnow() + timedelta(days=3)
        session.add(soon)
    rows = {row["id"]: row for row in services.list_risk_acceptances("shop")["acceptances"]}
    assert rows[first]["expiring_soon"] and not rows[first]["expired"]
    assert services.list_risk_acceptances("shop", projects=["billing"])["total"] == 0
    # The reason of the acceptance is its first comment
    reason, comment = services.list_finding_comments(first)
    assert (reason.author, reason.body) == ("alice", "Reviewed by the security team")
    assert comment.author == "bob"
    assert (
        comment.body.startswith("Renewed until the rewrite") and "abcd1234efgh" not in comment.body
    )
    # A new expiry date alone adds no comment, a new reason does
    later = utcnow() + timedelta(days=60)
    services.update_finding_status(
        first, FindingStatus.ACCEPTED, "bob", "Reviewed by the security team", later
    )
    services.update_finding_status(first, FindingStatus.ACCEPTED, "bob", "Kept until v2", later)
    assert [c.body for c in services.list_finding_comments(first)][2:] == ["Kept until v2"]
    # The comments outlive the acceptance they discussed
    services.update_finding_status(first, FindingStatus.OPEN, "bob")
    assert len(services.list_finding_comments(first)) == 3
    with pytest.raises(ValueError, match="empty"):
        services.add_finding_comment(first, "bob", "   ")
    with pytest.raises(services.NotFoundError):
        services.add_finding_comment(999, "bob", "Some comment")
