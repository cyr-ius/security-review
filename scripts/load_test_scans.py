"""Load test of the codebase scans: throughput, waiting time and refusals under concurrency.

Usage:
    uv run python scripts/load_test_scans.py PATH --local 2 --concurrency 1,2,4
    SECREVIEW_CI_TOKEN=... uv run python scripts/load_test_scans.py PATH \\
        --url https://secreview.example.com --project load-test --concurrency 1,5,20

It sends the files of PATH, read as ``security-review-ci scan-codebase`` does, from several
clients at once, and waits for its turn in the queue as that client does. Nothing is saved: the
storage of the reports is not measured. ``--copies`` repeats the files under other directories
to get closer to a large repository; the copies do not import each other.

``--local N`` starts a disposable controller (SQLite, temporary directory) and N scan engines on
the loopback address, stops them at the end, and also gives the peak memory of the engines. With
``--url``, only use a deployment you may load: the scans take the slots of the real pipelines.

Exit code: 0 every scan succeeded, 1 some failed or were refused, 2 usage or environment error.
"""

import argparse
import json
import math
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from security_review import ci_client

START_SECONDS = 60
STOP_SECONDS = 15
# Memory an engine may take during a scan, checked before --local starts them
ENGINE_MEMORY_GB = 4.0


@dataclass(frozen=True)
class Outcome:
    """One scan: whether it succeeded, its duration (retries included) and its refusals."""

    succeeded: bool
    seconds: float
    busy: int
    error: str = ""


def build_payload(path: str, excludes: list[str], copies: int, project: str) -> dict:
    """The scan request of PATH, its files repeated ``copies`` times.

    Raises:
        ValueError: If PATH has no file to scan.
    """
    files = ci_client.collect_sources(path, excludes, 1_048_576, True)["files"]
    if not files:
        raise ValueError(f"No file to scan in {path}")
    repeated = [
        {"path": f"copy{number}/{file['path']}" if number else file["path"]}
        | {"content": file["content"]}
        for number in range(copies)
        for file in files
    ]
    return {"project": project, "files": repeated}


def scan_once(fetch: ci_client.Fetch, url: str, token: str, payload: dict, args) -> Outcome:
    """Send one scan as ``security-review-ci`` does: in the queue of the controller, or with
    ``--queue-wait 0`` retried while the controller is busy."""
    # A file of its own: the controller would reuse the result of the previous identical scan
    marker = {"path": f"load_test_{secrets.token_hex(8)}.py", "content": "\n"}
    payload = payload | {"files": [*payload.get("files", []), marker]}
    started = time.monotonic()
    busy = 0

    def counted(*request: object) -> tuple[int, str, bytes, str | None]:
        """Send a request, counting the refusals of a busy controller."""
        nonlocal busy
        answer = fetch(*request)
        busy += answer[0] == 503
        return answer

    error = ""
    try:
        ci_client.scan_in_turn(
            url, payload, token, counted, False, args.busy_retries, args.queue_wait
        )
    except ci_client.RefusedError as exc:
        error = f"HTTP {exc.status}"
    except ValueError as exc:
        error = "turn never came" if "--queue-wait" in str(exc) else str(exc)
    return Outcome(not error, time.monotonic() - started, busy, error)


def percentile(values: Sequence[float], rank: float) -> float:
    """Nearest-rank percentile of ``values`` (0 without any)."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(rank / 100 * len(ordered)) - 1)] if ordered else 0.0


def summarize(concurrency: int, outcomes: Sequence[Outcome], elapsed: float) -> dict:
    """Figures of a stage; the durations are those of the successful scans only."""
    done = [outcome.seconds for outcome in outcomes if outcome.succeeded]
    return {
        "concurrency": concurrency,
        "scans": len(outcomes),
        "succeeded": len(done),
        "failed": len(outcomes) - len(done),
        "busy_answers": sum(outcome.busy for outcome in outcomes),
        "p50_seconds": round(percentile(done, 50), 1),
        "p95_seconds": round(percentile(done, 95), 1),
        "scans_per_hour": round(len(done) * 3600 / elapsed) if elapsed else 0,
        "errors": sorted({outcome.error for outcome in outcomes if outcome.error}),
    }


def _free_port() -> int:
    """A free port of the loopback address."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _wait_ready(url: str, process: subprocess.Popen) -> None:
    """Wait until ``url`` answers 200.

    Raises:
        ValueError: If the process stopped or did not answer in START_SECONDS.
    """
    deadline = time.monotonic() + START_SECONDS
    while time.monotonic() < deadline and process.poll() is None:
        try:
            with urllib.request.urlopen(url, timeout=2):  # noqa: S310 (loopback URL)
                return
        except OSError:
            time.sleep(0.3)
    raise ValueError(f"{url} did not start: see the logs above")


def _available_memory_gb() -> float | None:
    """Available memory (Linux), None elsewhere."""
    try:
        lines = Path("/proc/meminfo").read_text().splitlines()
    except OSError:
        return None
    kib = next((line.split()[1] for line in lines if line.startswith("MemAvailable:")), None)
    return int(kib) / 1024**2 if kib else None


class MemoryPeak(threading.Thread):
    """Peak resident memory of each process and its children, sampled in /proc (Linux)."""

    def __init__(self, pids: Sequence[int]) -> None:
        """Watch the process trees of ``pids``."""
        super().__init__(daemon=True)
        self.peaks = dict.fromkeys(pids, 0)
        self._stopped = threading.Event()

    def run(self) -> None:
        """Sample until stopped."""
        while not self._stopped.wait(0.5):
            parents, resident = {}, {}
            for status in Path("/proc").glob("[0-9]*/status"):
                try:
                    fields = dict(
                        line.split(":", 1)
                        for line in status.read_text().splitlines()
                        if ":" in line
                    )
                except OSError:
                    continue
                pid = int(status.parent.name)
                parents[pid] = int(fields["PPid"])
                resident[pid] = int(fields.get("VmRSS", "0").split()[0])
            for root in self.peaks:
                total = 0
                for pid, kib in resident.items():
                    ancestor = pid
                    while ancestor and ancestor != root:
                        ancestor = parents.get(ancestor, 0)
                    total += kib if ancestor == root else 0
                self.peaks[root] = max(self.peaks[root], total)

    def stop(self) -> list[float]:
        """Stop sampling and return the peaks in GiB."""
        self._stopped.set()
        self.join()
        return [round(kib / 1024**2, 1) for kib in self.peaks.values()]


@contextmanager
def local_deployment(engines: int, jobs: int, project: str) -> Iterator[tuple[str, str, list[int]]]:
    """Run a disposable controller and its scan engines: its URL, a ``ci`` token and the
    process ids of the engines.

    Raises:
        ValueError: If a program is missing or does not start.
    """
    controller, engine, opengrep = (
        shutil.which(name)
        for name in ("security-review-controller", "security-review-scan-engine", "opengrep")
    )
    if not controller or not engine or not opengrep:
        raise ValueError("--local needs opengrep and the installed package (uv run)")
    with tempfile.TemporaryDirectory(prefix="secreview-load-") as temporary:
        # Neither the settings of the shell nor a .env (current directory): never the real database
        base = {k: v for k, v in os.environ.items() if not k.upper().startswith("SECREVIEW_")} | {
            "SECREVIEW_DATABASE_URL": f"sqlite:///{temporary}/load.db",
            "SECREVIEW_SCAN_ENGINE_TOKEN": secrets.token_hex(32),
            "SECREVIEW_OPENGREP_ENABLED": "true",
            "SECREVIEW_OPENGREP_BINARY": opengrep,
            "SECREVIEW_OPENGREP_JOBS": str(jobs),
            "SECREVIEW_LOG_LEVEL": "WARNING",
        }
        processes: list[subprocess.Popen] = []

        def start(command: list[str], name: str, extra: dict[str, str]) -> subprocess.Popen:
            """Start a server on a free loopback port and wait for its /healthz."""
            port = _free_port()
            rules = {"SECREVIEW_OPENGREP_RULES_DIR": f"{temporary}/{name}"}
            process = subprocess.Popen(
                [*command, "--host", "127.0.0.1", "--port", str(port)],
                cwd=temporary,
                env=base | rules | extra,
                stdout=sys.stderr,
            )
            processes.append(process)
            urls[name] = f"http://127.0.0.1:{port}"
            _wait_ready(f"{urls[name]}/healthz", process)
            return process

        urls: dict[str, str] = {}
        try:
            for command in (
                ["db", "upgrade"],
                ["token", "create", "--label", "load-test", "--role", "ci", "--project", project],
            ):
                result = subprocess.run(
                    [controller, *command],
                    cwd=temporary,
                    env=base,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if result.returncode:
                    raise ValueError(f"{' '.join(command[:2])} failed: {result.stderr[-500:]}")
            token = json.loads(result.stdout)["token"]
            start([controller, "serve"], "controller", {})
            address = {"SECREVIEW_CONTROLLER_URL": urls["controller"]}
            pids = [start([engine], f"engine{n}", address).pid for n in range(engines)]
            yield urls["controller"], token, pids
        finally:
            # The engines first: they tell the controller that they leave
            for process in reversed(processes):
                process.terminate()
                try:
                    process.wait(STOP_SECONDS)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def run_stages(
    url: str, token: str, payload: dict, args: argparse.Namespace, pids: Sequence[int] = ()
) -> list[dict]:
    """Run a stage per concurrency and print its figures as a line of a table."""
    fetch = ci_client.urllib_fetch(timeout=args.timeout)
    print(
        f"{'clients':>7} {'ok':>4} {'failed':>6} {'busy':>5} "
        f"{'p50 s':>7} {'p95 s':>7} {'scans/h':>8}"
    )
    stages = []
    for concurrency in args.concurrency:
        memory = MemoryPeak(pids) if pids and Path("/proc/self/status").exists() else None
        if memory:
            memory.start()
        started = time.monotonic()
        with ThreadPoolExecutor(concurrency) as pool:
            outcomes = list(
                pool.map(
                    lambda _: scan_once(fetch, url, token, payload, args),
                    range(concurrency * args.scans_per_client),
                )
            )
        stage = summarize(concurrency, outcomes, time.monotonic() - started)
        if memory:
            stage["engine_peak_gib"] = memory.stop()
        stages.append(stage)
        print(
            f"{concurrency:>7} {stage['succeeded']:>4} {stage['failed']:>6} "
            f"{stage['busy_answers']:>5} {stage['p50_seconds']:>7} {stage['p95_seconds']:>7} "
            f"{stage['scans_per_hour']:>8}"
            + (f"  peak GiB per engine: {stage['engine_peak_gib']}" if memory else "")
            + (f"  {'; '.join(stage['errors'])}" if stage["errors"] else ""),
            flush=True,
        )
    return stages


def _positive(value: str) -> int:
    """A strictly positive integer argument."""
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _parser() -> argparse.ArgumentParser:
    """Options of the command."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("path", help="directory whose files are scanned")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--local", type=_positive, metavar="N", help="disposable, with N engines")
    target.add_argument("--url", help=f"controller to load (token in {ci_client.TOKEN_VARIABLE})")
    parser.add_argument("--project", default="load-test")
    parser.add_argument(
        "--concurrency",
        type=lambda value: [_positive(part) for part in value.split(",")],
        default=[1, 2, 4],
        help="clients at once, one stage per value (default: 1,2,4)",
    )
    parser.add_argument("--scans-per-client", type=_positive, default=2)
    parser.add_argument("--copies", type=_positive, default=1, help="repeat the files")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    parser.add_argument("--jobs", type=_positive, default=2, help="OpenGrep jobs (--local)")
    parser.add_argument("--busy-retries", type=int, default=ci_client.DEFAULT_BUSY_RETRIES)
    parser.add_argument("--queue-wait", type=int, default=ci_client.DEFAULT_QUEUE_WAIT)
    parser.add_argument("--timeout", type=_positive, default=900, help="seconds per request")
    parser.add_argument(
        "--engine-memory-gb",
        type=float,
        default=ENGINE_MEMORY_GB,
        help="memory --local needs free per engine (default: 4; less for a small PATH)",
    )
    parser.add_argument("--output", help="also write the figures to this JSON file")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the load test and return the exit code."""
    args = _parser().parse_args(argv)
    try:
        payload = build_payload(args.path, args.exclude, args.copies, args.project)
        files, size = len(payload["files"]), len(json.dumps(payload))
        print(f"{files} files, {size / 1e6:.1f} MB per scan")
        if args.local:
            available, needed = _available_memory_gb(), args.local * args.engine_memory_gb
            if available is not None and available < needed:
                raise ValueError(
                    f"{args.local} engine(s) may need {needed:.1f} GiB and {available:.1f} GiB are "
                    "available: use fewer engines, or --engine-memory-gb with a small PATH"
                )
            with local_deployment(args.local, args.jobs, args.project) as (url, token, pids):
                stages = run_stages(url, token, payload, args, pids)
        else:
            token = os.environ.get(ci_client.TOKEN_VARIABLE, "")
            if not token:
                raise ValueError(f"{ci_client.TOKEN_VARIABLE} is not set")
            stages = run_stages(args.url, token, payload, args)
        if args.output:
            document = {"files": files, "request_bytes": size, "stages": stages}
            Path(args.output).write_text(json.dumps(document, indent=2) + "\n")
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1 if any(stage["failed"] for stage in stages) else 0


if __name__ == "__main__":
    sys.exit(main())
