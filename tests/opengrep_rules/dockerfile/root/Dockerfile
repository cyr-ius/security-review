# Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
# ruleid: secreview.dockerfile.from-not-pinned
FROM python:3.14-slim
RUN pip install app
# ruleid: secreview.dockerfile.runs-as-root
CMD ["app"]
