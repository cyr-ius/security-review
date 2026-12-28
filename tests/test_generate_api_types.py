"""TypeScript types of the web interface: generated from the OpenAPI schema, never stale."""

import importlib.util
from pathlib import Path

from fastapi import APIRouter, FastAPI
from pydantic import BaseModel

from security_review.web_api import create_app

ROOT = Path(__file__).resolve().parent.parent


def _load():
    spec = importlib.util.spec_from_file_location(
        "generate_api_types", ROOT / "scripts/generate_api_types.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_committed_types_match_the_api():
    module = _load()
    generated = module.render(create_app(ui=False, swagger=False))
    up_to_date = module.TARGET.read_text(encoding="utf-8") == generated
    assert up_to_date, "stale types: run `uv run python scripts/generate_api_types.py`"


class Sent(BaseModel):
    """Body of a request."""

    size: int = 1


class Answer(BaseModel):
    """Always complete."""

    size: int = 1


class Trimmed(BaseModel):
    """Sent without its unset fields."""

    size: int = 1


def test_only_the_fields_that_may_be_missing_are_optional():
    router = APIRouter()

    @router.post("/answer")
    def answer(body: Sent) -> Answer:
        return Answer(size=body.size)

    @router.get("/trimmed", response_model_exclude_unset=True)
    def trimmed() -> Trimmed:
        return Trimmed()

    app = FastAPI()
    app.include_router(router)
    text = _load().render(app)

    assert "export interface Answer {\n  size: number;\n}" in text
    assert "export interface Sent {\n  size?: number;\n}" in text
    assert "export interface Trimmed {\n  size?: number;\n}" in text
