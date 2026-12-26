# Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
# Exceptional conditions: checks that fail open, ignored errors, details sent to the client.
import logging
import traceback

import jwt
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from flask import jsonify

app = FastAPI()
logger = logging.getLogger(__name__)


def has_permission(user, action):
    try:
        return policy.allows(user, action)
    except Exception as error:
        logger.warning("policy unavailable: %r", error)
        # ruleid: secreview.python.fail-open-on-error
        return True


async def verify_webhook(body, signature):
    try:
        await keys.check(body, signature)
        # ok: secreview.python.fail-open-on-error
        return True
    except ValueError:
        # ok: secreview.python.fail-open-on-error
        return False


def is_allowed(user):
    try:
        return limiter.hit(user)
    except:
        # ruleid: secreview.python.fail-open-on-error
        return True


def is_token_expired(token):
    try:
        return jwt.decode(token, KEY, algorithms=["HS256"])["exp"] < now()
    except jwt.PyJWTError:
        # ok: secreview.python.fail-open-on-error
        return True


def issue_token(user):
    try:
        store.add(user)
    except KeyError:
        # ok: secreview.python.fail-open-on-error
        return True


def handle_event(event):
    try:
        # ruleid: secreview.python.verification-error-ignored
        verify_signature(event)
    except InvalidSignature:
        pass
    process(event)


def handle_logged(event):
    try:
        # ruleid: secreview.python.verification-error-ignored
        event.verify(KEY)
    except Exception as error:
        logger.error("bad signature: %r", error)
    process(event)


def handle_event_safely(event):
    try:
        # ok: secreview.python.verification-error-ignored
        verify_signature(event)
    except InvalidSignature:
        logger.error("bad signature")
        raise
    process(event)


def any_key_matches(event, keys):
    for key in keys:
        try:
            # ok: secreview.python.verification-error-ignored
            key.verify(event)
            return True
        except InvalidSignature:
            pass
    return False


def logged_then_denied(event, key):
    try:
        # ok: secreview.python.verification-error-ignored
        key.verify(event)
    except InvalidSignature as error:
        logger.error("bad signature: %r", error)
        return False
    return process(event)


def matches(event, key):
    try:
        # ok: secreview.python.verification-error-ignored
        key.verify(event)
    except InvalidSignature:
        pass
    else:
        return True
    return False


@app.get("/report")
def report():
    try:
        return build()
    except LookupError as error:
        # ok: secreview.python.error-details-in-response
        raise HTTPException(status_code=404, detail=str(error))
    except Exception as error:
        # ruleid: secreview.python.error-details-in-response
        raise HTTPException(status_code=500, detail=f"failed: {error}")


def export():
    try:
        return build()
    except Exception as error:
        logger.exception("export failed")
        if debug:
            # ruleid: secreview.python.error-details-in-response
            return jsonify({"error": str(error)}), 500
        if verbose:
            # ruleid: secreview.python.error-details-in-response
            return jsonify(trace=traceback.format_exc())
        # ok: secreview.python.error-details-in-response
        return jsonify({"error": "internal error"}), 500


@app.exception_handler(Exception)
async def on_error(request, exc):
    # ruleid: secreview.python.error-details-in-response
    return JSONResponse(status_code=500, content={"detail": str(exc)})
