"""Generate the TypeScript types of the web interface from the OpenAPI schema of the REST API.

Each schema of the controller API (``web_api/schemas/``) becomes one exported type of
``web/src/app/core/models/api.generated.ts``. The generated file is committed, so that the web
interface builds without Python; ``tests/test_generate_api_types.py`` fails when it is stale.

FastAPI always sends every field of an answer, also those with a default value: they are
required in the type of an answer, and optional in the type of a request.

Usage: ``uv run python scripts/generate_api_types.py [--check]``. With ``--check``, nothing is
written and the exit code is 1 when the file is not up to date.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.routing import APIRoute, iter_route_contexts
from sqlmodel import SQLModel, StaticPool, create_engine

from security_review.config import Settings, get_settings
from security_review.storage.database import set_engine
from security_review.web_api import create_app

TARGET = Path(__file__).resolve().parent.parent / "web/src/app/core/models/api.generated.ts"
HEADER = """\
// Generated from the OpenAPI schema by scripts/generate_api_types.py: do not edit.
// Change the schemas of src/security_review/web_api/schemas/, then run:
//   uv run python scripts/generate_api_types.py
"""
REF_PREFIX = "#/components/schemas/"
IDENTIFIER_RE = re.compile(r"[A-Za-z_$][\w$]*")
SCALARS = {"string": "string", "integer": "number", "number": "number", "boolean": "boolean"}

type Schema = dict[str, Any]


def build_app() -> FastAPI:
    """Return the controller application with the default settings and an empty database.

    The configuration of the machine (.env file, SECREVIEW_* variables) is ignored: it must
    neither change the result nor give access to a real database.
    """
    Settings.model_config["env_file"] = None
    for name in [name for name in os.environ if name.upper().startswith("SECREVIEW_")]:
        del os.environ[name]
    get_settings.cache_clear()
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    SQLModel.metadata.create_all(engine)
    set_engine(engine)
    try:
        return create_app(ui=False, swagger=False)
    finally:
        set_engine(None)
        engine.dispose()


def refs_of(node: Any) -> set[str]:
    """Return the names of the schemas a part of the document refers to directly."""
    if isinstance(node, list):
        return set().union(*(refs_of(item) for item in node))
    if not isinstance(node, dict):
        return set()
    found = set().union(*(refs_of(value) for value in node.values()))
    ref = node.get("$ref")
    if isinstance(ref, str):
        found.add(ref.removeprefix(REF_PREFIX))
    return found


def closure(names: Iterable[str], schemas: dict[str, Schema]) -> set[str]:
    """Return these schemas and every schema they refer to, directly or not."""
    seen: set[str] = set()
    pending = list(names)
    while pending:
        name = pending.pop()
        if name not in seen:
            seen.add(name)
            pending.extend(refs_of(schemas[name]))
    return seen


def partial_schemas(app: FastAPI, document: Schema) -> set[str]:
    """Return the schemas whose fields with a default value may be missing.

    Those of the requests, and those of the answers sent without their unset fields.
    """
    schemas = document["components"]["schemas"]
    partial: set[str] = set()
    for methods in document["paths"].values():
        for operation in methods.values():
            partial |= refs_of(operation.get("requestBody"))
            partial |= refs_of(operation.get("parameters"))
    # The included routers are nested in app.routes: this iterator gives every route
    for context in iter_route_contexts(app.routes):
        route = context.original_route
        if isinstance(route, APIRoute) and (
            route.response_model_exclude_unset
            or route.response_model_exclude_defaults
            or route.response_model_exclude_none
        ):
            for method in route.methods:
                operation = document["paths"][context.path][method.lower()]
                partial |= refs_of(operation["responses"])
    return closure(partial, schemas)


def type_name(name: str) -> str:
    """Return the TypeScript name of a schema (``Model-Input`` becomes ``ModelInput``)."""
    return re.sub(r"\W", "", name)


def comment(text: str | None, indent: str = "") -> str:
    """Return a description as a JSDoc comment, or nothing without a description."""
    if not text:
        return ""
    lines = [line.rstrip() for line in text.replace("*/", "*\\/").strip().splitlines()]
    if len(lines) == 1:
        return f"{indent}/** {lines[0]} */\n"
    body = "".join(f"{indent} * {line}".rstrip() + "\n" for line in lines)
    return f"{indent}/**\n{body}{indent} */\n"


def expression(schema: Schema, partial: bool, indent: str = "") -> str:
    """Return the TypeScript expression of a schema.

    Raises:
        ValueError: If the schema uses a keyword that has no translation here.
    """
    if "$ref" in schema:
        return type_name(schema["$ref"].removeprefix(REF_PREFIX))
    if "const" in schema:
        return json.dumps(schema["const"])
    if "enum" in schema:
        return " | ".join(json.dumps(value) for value in schema["enum"])
    for keyword in ("anyOf", "oneOf"):
        if keyword in schema:
            parts = [expression(option, partial, indent) for option in schema[keyword]]
            return " | ".join(dict.fromkeys(parts))
    if "allOf" in schema:
        return " & ".join(f"({expression(part, partial, indent)})" for part in schema["allOf"])
    kind = schema.get("type")
    if kind in SCALARS:
        return SCALARS[kind]
    if kind == "null":
        return "null"
    if kind == "array":
        if "prefixItems" in schema:
            items = (expression(item, partial, indent) for item in schema["prefixItems"])
            return f"[{', '.join(items)}]"
        return f"Array<{expression(schema.get('items', {}), partial, indent)}>"
    if kind == "object":
        return object_expression(schema, partial, indent)
    if kind is None:
        return "unknown"
    raise ValueError(f"Unsupported schema type: {kind!r}")


def object_expression(schema: Schema, partial: bool, indent: str) -> str:
    """Return the TypeScript expression of an object: its fields, or a dictionary."""
    if "properties" not in schema:
        values = schema.get("additionalProperties")
        value = expression(values, partial, indent) if isinstance(values, dict) else "unknown"
        keys = schema.get("propertyNames")
        if keys and ("$ref" in keys or "enum" in keys):
            # A dictionary keyed by an enumeration does not promise every key
            return f"Partial<Record<{expression(keys, partial, indent)}, {value}>>"
        return f"Record<string, {value}>"
    required = schema.get("required", []) if partial else schema["properties"]
    inner = indent + "  "
    fields = ""
    for name, field in schema["properties"].items():
        key = name if IDENTIFIER_RE.fullmatch(name) else json.dumps(name)
        mark = "" if name in required else "?"
        fields += comment(field.get("description"), inner)
        fields += f"{inner}{key}{mark}: {expression(field, partial, inner)};\n"
    return f"{{\n{fields}{indent}}}"


def render(app: FastAPI) -> str:
    """Return the content of the generated file."""
    document = app.openapi()
    schemas = document["components"]["schemas"]
    partial = partial_schemas(app, document)
    parts = [HEADER]
    for name, schema in sorted(schemas.items()):
        body = expression(schema, name in partial)
        head = comment(schema.get("description"))
        if "properties" in schema:
            parts.append(f"{head}export interface {type_name(name)} {body}\n")
        else:
            parts.append(f"{head}export type {type_name(name)} = {body};\n")
    return "\n".join(parts)


def main(argv: list[str]) -> int:
    """Write the generated file, or check it with ``--check``."""
    content = render(build_app())
    if "--check" not in argv:
        TARGET.write_text(content, encoding="utf-8")
        return 0
    if TARGET.is_file() and TARGET.read_text(encoding="utf-8") == content:
        return 0
    print(
        f"{TARGET.name} is stale: run `uv run python scripts/generate_api_types.py`",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
