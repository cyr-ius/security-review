"""Agent Skills served over MCP (SEP-2640): the development standards and checklists as skills.

Each enabled development standard and each checklist domain is a one-file skill, its
``SKILL.md``, served by the Skills extension of the MCP SDK (``skills/list``, ``skills/get``,
``resources/read``):

- ``skill://secreview/<slug>-standard/SKILL.md``
- ``skill://secreview/<domain>-checklist/SKILL.md`` (``all-languages-checklist`` for ``*``)

The suffix keeps the standard and the checklist of one technology (``python``) apart: a host
installs a skill under its name. The content lives in the database and an administrator can
change it at any time, so the catalog is rebuilt from the current rows on each request; the SDK
computes the digests on the bytes ``resources/read`` returns, so a change made in the web
interface changes the digest and the host asks the user to approve the new content.

The Skills API of the SDK is provisional (the extension is in Beta).
"""

import hashlib
import logging
import re
from typing import Any

import anyio.to_thread
from mcp.extensions.skills.catalog import SkillCatalog, SkillDefinition
from mcp.extensions.skills.server import Skills
from mcp.extensions.skills.types import MAX_TOTAL_SIZE

from .. import standards
from . import registry
from .rules_loader import ALL_LANGUAGES_DOMAIN

logger = logging.getLogger("security_review")

# Organizational prefix of the skills of this server (first segment of every skill path)
PREFIX = "secreview"
# Suffix of the skill name of each kind of content
KINDS = {"standards": "standard", "checklists": "checklist"}
# Agent Skills limits on the name and the description of the frontmatter
MAX_NAME_CHARS = 64
MAX_DESCRIPTION_CHARS = 1024
# Name given to the checklist domain "*" (a star is no skill name)
ALL_LANGUAGES_NAME = "all-languages"

# Valid Agent Skills name: lowercase letters, digits and single hyphens, not at either end
_NAME_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_WHITESPACE_RE = re.compile(r"\s+")

# Last catalog built, by the digest of its files: rebuilt only when the content changes
_cache: tuple[str, SkillCatalog] | None = None


# ── Names ────────────────────────────────────────────────────────────────────


def skill_name(kind: str, key: str) -> str | None:
    """Turn a standard slug or a checklist domain into an Agent Skills name.

    ``node.js`` gives ``node-js-standard``, ``c++`` gives ``c-plus-plus-...``, ``c#`` gives
    ``c-sharp-...`` and the domain ``*`` gives ``all-languages-checklist``. Returns ``None``
    when no valid name comes out.
    """
    if key == ALL_LANGUAGES_DOMAIN:
        base = ALL_LANGUAGES_NAME
    else:
        text = key.lower().replace("+", "-plus-").replace("#", "-sharp-")
        base = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    name = f"{base}-{KINDS[kind]}"
    return name if len(name) <= MAX_NAME_CHARS and _NAME_RE.fullmatch(name) else None


def skill_uri(name: str) -> str:
    """Return the URI of the ``SKILL.md`` of a skill."""
    return f"skill://{PREFIX}/{name}/SKILL.md"


def _sources() -> dict[str, tuple[str, str]]:
    """Map every skill name to its kind and key (standard slug or checklist domain).

    Two keys that give the same name (``node.js`` and ``node-js``) are both left out: a skill
    name must lead to one content only.
    """
    keys = {
        "standards": [item["slug"] for item in standards.list_standards()],
        "checklists": list(registry.domains()),
    }
    by_name: dict[str, list[tuple[str, str]]] = {}
    for kind, values in keys.items():
        for key in values:
            if (name := skill_name(kind, key)) is not None:
                by_name.setdefault(name, []).append((kind, key))
    sources = {}
    for name, same in sorted(by_name.items()):
        if len(same) == 1:
            sources[name] = same[0]
        else:
            logger.debug("Skill name %s left out: several entries give it", name)
    return sources


# ── Rendering ────────────────────────────────────────────────────────────────


def _one_line(text: str, limit: int) -> str:
    """Return a text on one printable line, cut to ``limit`` characters."""
    printable = "".join(char if char.isprintable() else " " for char in text)
    return _WHITESPACE_RE.sub(" ", printable).strip()[:limit].strip()


def _definition(name: str, kind: str, key: str) -> SkillDefinition:
    """Return the skill of a standard or a checklist domain, from the current rows.

    The SDK writes the frontmatter (quoted YAML): a description typed by an administrator stays
    one string and cannot add a field such as ``allowed-tools``.
    """
    if kind == "standards":
        standard = standards.get_standard(key)
        scope = ", ".join(standard["technologies"]) or standard["slug"]
        about = standard["description"] or standard["title"]
        description = f"Development standard: {about} Applies to: {scope}."
        if standard["file_patterns"]:
            description += f" Files: {', '.join(standard['file_patterns'])}."
        description += " Read it before writing code in these technologies."
        body = standards.render_standard_markdown(standard)
    else:
        items = registry.get_checklist(key)
        label = "every language" if key == ALL_LANGUAGES_DOMAIN else f"the {key} domain"
        description = (
            f"Security review checklist for {label}: {len(items)} verification points. "
            "Walk through them during a security review and give each one an outcome in the "
            "checklist_results of save_security_report."
        )
        body = registry.render_checklist_markdown(key)
    return SkillDefinition(
        name=name,
        description=_one_line(description, MAX_DESCRIPTION_CHARS),
        instructions=body,
        frontmatter={"metadata": {"secreview-kind": kind, "secreview-key": key}},
    )


def _files() -> dict[str, str | bytes]:
    """Return the ``SKILL.md`` of every skill, by its path under the prefix.

    A skill that cannot be built (removed since the listing, invalid, larger than the SEP-2640
    limit) is left out and logged: one bad row never hides the other skills.
    """
    files: dict[str, str | bytes] = {}
    for name, (kind, key) in _sources().items():
        try:
            content = SkillCatalog(_definition(name, kind, key)).files[f"{name}/SKILL.md"]
        except (ValueError, LookupError) as exc:
            logger.warning("Skill %s not served: %s", name, exc)
            continue
        if len(content) > MAX_TOTAL_SIZE:
            logger.warning("Skill %s not served: larger than %d bytes", name, MAX_TOTAL_SIZE)
            continue
        files[f"{PREFIX}/{name}/SKILL.md"] = content
    return files


def build_catalog() -> SkillCatalog:
    """Return the catalog of the skills, from the current rows (reused while they are unchanged)."""
    global _cache
    files = _files()
    digest = hashlib.sha256()
    for path, content in sorted(files.items()):
        data = content.encode() if isinstance(content, str) else content
        digest.update(f"{path}\0{len(data)}\0".encode() + data)
    key = digest.hexdigest()
    if _cache is None or _cache[0] != key:
        _cache = (key, SkillCatalog(files))
    return _cache[1]


async def _get_catalog(ctx: Any) -> SkillCatalog:
    """Catalog of a request: read from the database in a worker thread."""
    return await anyio.to_thread.run_sync(build_catalog)


def extension() -> Skills:
    """Return the Skills extension of the MCP server."""
    return Skills(get_catalog=_get_catalog)
