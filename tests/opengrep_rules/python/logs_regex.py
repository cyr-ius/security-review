# Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
# Log injection, regular expressions and format strings built from request data.
import json
import logging
import re
import string

from flask import Flask, request
from pydantic import BaseModel

app = Flask(__name__)
logger = logging.getLogger(__name__)
MESSAGE = "failed login for %r"


@app.get("/login")
def login():
    user = request.args["user"]
    # ruleid: secreview.python.taint-log-injection
    logger.warning("failed login for %s", user)
    # ruleid: secreview.python.taint-log-injection
    logging.info(f"login {user}")
    # ok: secreview.python.taint-log-injection
    logger.warning("failed login for %s", user.replace("\n", " ").replace("\r", " "))
    # ok: secreview.python.taint-log-injection
    logger.warning("failed login for %r", repr(user))
    # ok: secreview.python.taint-log-injection
    logger.info("payload %s", json.dumps(user))
    # ok: secreview.python.taint-log-injection
    logger.warning("failed login for %r", user)
    # ok: secreview.python.taint-log-injection
    logger.warning("100%% refused for %r: %s", user, "conflict")
    # ruleid: secreview.python.taint-log-injection
    logger.warning("100%% refused for %r: %s", user, user)
    # ruleid: secreview.python.taint-log-injection
    logger.log(logging.WARNING, MESSAGE, user)
    # ruleid: secreview.python.taint-log-injection
    logger.warning("failed login for %s", user.replace("\r\n", " "))
    return "ok"


class Retention(BaseModel):
    label: str
    keep: int | None = None
    locked: bool


@app.put("/retention")
def set_retention(body: Retention):
    # ok: secreview.python.taint-log-injection
    logger.info("retention kept %s, locked %s", body.keep, body.locked)
    # ruleid: secreview.python.taint-log-injection
    logger.info("retention %s", body.label)
    return "ok"


@app.put("/settings")
def set_settings(body: SettingsUpdate):
    values = body.model_dump(exclude_unset=True)
    # ok: secreview.python.taint-log-injection
    logger.info("settings %s changed", ", ".join(sorted(values)))
    # ok: secreview.python.taint-log-injection
    logger.info("settings %s changed", ", ".join(sorted(body.model_dump())))
    # ok: secreview.python.taint-log-injection
    logger.info("settings set to %s", values)
    # ok: secreview.python.taint-log-injection
    logger.info("download set to %s every %s h", body.enabled, body.update_interval_hours)
    # ruleid: secreview.python.taint-log-injection
    logger.info("address set to %s", values["address"])
    # ruleid: secreview.python.taint-log-injection
    logger.info("settings set to %s", ", ".join(values.values()))
    # ruleid: secreview.python.taint-log-injection
    logger.info("tags set to %s", ", ".join(sorted(body.tags)))
    # ruleid: secreview.python.taint-log-injection
    logger.info("label set to %s", body.label)
    return "ok"


@app.get("/search")
def search(items):
    term = request.args["q"]
    # ruleid: secreview.python.taint-regex-injection
    matcher = re.compile(term)
    # ok: secreview.python.taint-regex-injection
    escaped = re.compile(re.escape(term))
    # ok: secreview.python.taint-regex-injection
    fixed = re.search(r"^[a-z]+$", term)
    for known in (re.compile("a"),):
        # ok: secreview.python.taint-regex-injection
        known.match(term)
    return [item for item in items if matcher.search(item) or escaped.search(item) or fixed]


@app.get("/greeting")
def greeting(user):
    template = request.args["template"]
    # ruleid: secreview.python.taint-format-string
    text = template.format(user=user)
    # ruleid: secreview.python.taint-format-string
    other = string.Formatter().format(template, user=user)
    # ok: secreview.python.taint-format-string
    safe = "Hello {name}".format(name=request.args["name"])
    # ok: secreview.python.taint-format-string
    substituted = string.Template(template).safe_substitute(name=user.name)
    return text + other + safe + substituted
