"""Bound of the request bodies of the controller (413 above), before FastAPI parses them.

Every route takes a small JSON body (MAX_BODY_BYTES), including the public ones (login, OIDC),
except the pack imports, which carry a TOML file, and the pipeline scans and reviews, which
carry the files of a whole codebase or a whole review (SECREVIEW_MAX_SCAN_REQUEST_MB).
http_server.BodyLimit applies these bounds inside the bearer middleware, so a request to a
protected route without a valid token is refused before its body is read.
"""

from .. import standards
from ..config import get_settings
from ..http_server import CONTENT_SCAN_PATH, IDE_SCAN_PATH, RULE_TEST_PATH
from ..rules.opengrep_rule_store import MAX_RULE_CHARS

# Body of any route of the controller, unless a prefix below gives another bound
MAX_BODY_BYTES = 512 * 1024
PACK_PREFIX = "/api/v1/packs/"
# The TOML text of a pack is escaped in a JSON string (quotes, backslashes, new lines)
MAX_PACK_BODY_BYTES = 2 * standards.MAX_PACK_BYTES
SCAN_PREFIX = "/api/v1/ci/scan/"
# A whole review: up to SECREVIEW_MAX_FINDINGS_PER_REPORT findings with their texts
REVIEW_REPORT_PATH = "/api/v1/ci/reports"


def body_limit(path: str) -> tuple[int, str]:
    """Bound (in bytes) of the body of a request to ``path``, and the hint of its 413 answer."""
    if path.startswith(SCAN_PREFIX) or path == REVIEW_REPORT_PATH:
        limit = get_settings().max_scan_request_mb * 1024 * 1024
        return limit, "SECREVIEW_MAX_SCAN_REQUEST_MB): exclude files or raise the limit"
    if path == CONTENT_SCAN_PATH:
        # A JSON string may escape each character on 6 bytes (\uXXXX)
        limit = 6 * get_settings().max_content_chars + MAX_BODY_BYTES
        return limit, "SECREVIEW_MAX_CONTENT_CHARS)"
    if path == RULE_TEST_PATH:
        limit = 6 * (get_settings().max_content_chars + MAX_RULE_CHARS) + MAX_BODY_BYTES
        return limit, "SECREVIEW_MAX_CONTENT_CHARS)"
    if path == IDE_SCAN_PATH:
        # One file of an editor: SECREVIEW_MAX_SCAN_FILE_CHARS escaped, within the scan bound
        settings = get_settings()
        limit = min(
            6 * settings.max_scan_file_chars + MAX_BODY_BYTES,
            settings.max_scan_request_mb * 1024 * 1024,
        )
        return limit, "SECREVIEW_MAX_SCAN_FILE_CHARS)"
    if path.startswith(PACK_PREFIX):
        return MAX_PACK_BODY_BYTES, "TOML pack)"
    return MAX_BODY_BYTES, "JSON request)"
