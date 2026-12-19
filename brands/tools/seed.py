"""Fill a throwaway database with fictitious projects, reports and findings for shots.py.

Usage: ``SECREVIEW_DATABASE_URL=sqlite:////tmp/brand.db uv run python brands/tools/seed.py``,
then ``security-review-controller user set-access admin --role admin --all-projects`` and
``security-review-controller serve --port 8765`` with the same database and
``SECREVIEW_PUBLIC_URL=http://127.0.0.1:8765``. Never against a real database.
"""

# ruff: noqa: E501  (SVG markup and fixture data read better on one line)

from security_review.auth import web_users
from security_review.reports.services import save_report
from security_review.storage.database import init_db
from security_review.storage.models import FindingCreate

init_db()
user = web_users.create_user(
    "admin", "Brand-Shots-2026!", [], [], "cli", web_users.AUTH_LOCAL, administrator=True
)
web_users.set_password(user["id"], "Brand-Shots-2026!", must_change=False, administrator=True)


def f(title, sev, rule, path, line, cwe, desc):
    return FindingCreate(
        title=title,
        severity=sev,
        rule_id=rule,
        file_path=path,
        line_start=line,
        cwe=cwe,
        description=desc,
        recommendation="See the rule documentation.",
    )


save_report(
    "orders-api",
    "Review of the order service.",
    [
        f(
            "SQL built with an f-string",
            "critical",
            "PY-001",
            "orders/repository.py",
            42,
            "CWE-89",
            "User input reaches a SQL query.",
        ),
        f(
            "API key committed in the repository",
            "critical",
            "GEN-007",
            "config/settings.py",
            18,
            "CWE-798",
            "A key is hardcoded.",
        ),
        f(
            "Container runs as root",
            "high",
            "CFG-012",
            "Dockerfile",
            3,
            "CWE-250",
            "No USER instruction.",
        ),
        f(
            "Unpinned dependency",
            "medium",
            "DEP-002",
            "requirements.txt",
            9,
            "CWE-1104",
            "No exact version.",
        ),
        f(
            "GitHub action not pinned to a SHA",
            "low",
            "CI-003",
            ".github/workflows/ci.yml",
            21,
            "CWE-829",
            "Tag reference.",
        ),
    ],
    branch="main",
    review_type="security-review",
    reviewer="agent",
)
save_report(
    "billing-web",
    "Review of the billing front end.",
    [
        f(
            "bypassSecurityTrustHtml on user input",
            "high",
            "NG-004",
            "src/app/comment.ts",
            57,
            "CWE-79",
            "Sanitizer bypassed.",
        ),
        f(
            "Token stored in localStorage",
            "medium",
            "NG-002",
            "src/app/auth.ts",
            12,
            "CWE-922",
            "Readable by any script.",
        ),
        f(
            "Hidden text addressed to an AI assistant",
            "info",
            "AI-001",
            "docs/README.md",
            4,
            None,
            "Invisible characters.",
        ),
    ],
    branch="main",
    review_type="security-review",
    reviewer="agent",
)
save_report(
    "payments-gateway",
    "Review of the payment gateway.",
    [
        f(
            "TLS verification disabled",
            "high",
            "GO-003",
            "client/http.go",
            31,
            "CWE-295",
            "InsecureSkipVerify set.",
        ),
        f("Weak hash for passwords", "high", "GO-007", "auth/hash.go", 14, "CWE-327", "MD5 used."),
        f(
            "Debug endpoint exposed",
            "medium",
            "GO-011",
            "server/routes.go",
            88,
            "CWE-489",
            "pprof routes public.",
        ),
        f(
            "Missing rate limit on login",
            "low",
            "GEN-012",
            "server/login.go",
            40,
            "CWE-307",
            "No throttling.",
        ),
    ],
    branch="main",
    review_type="codebase-review",
    reviewer="agent",
)
save_report(
    "inventory-service",
    "Review of the inventory service.",
    [],
    branch="main",
    review_type="security-review",
    reviewer="agent",
)
print("seeded")
