# Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
# ok: secreview.dockerfile.from-not-pinned
FROM python:3.14-slim@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
USER app
RUN pip install --user app
# ruleid: secreview.dockerfile.user-root
USER root
CMD ["app"]
