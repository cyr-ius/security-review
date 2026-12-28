"""Detection benchmark of the default rules: OWASP Benchmark scores and scans of real projects.

Usage:
    uv run python scripts/detection_benchmark.py owasp --workdir /tmp/bench --output owasp.json
    uv run python scripts/detection_benchmark.py corpus django gitea --workdir /tmp/bench --jobs 4

It clones each project at the commit pinned below into ``--workdir``, reads its files as
``security-review-ci scan-codebase`` does and scans them in this process with the engines of the
product, without and with the cross-file analysis. ``owasp`` scores the OWASP Benchmark (true
positive rate minus false positive rate, per CWE), ``corpus`` counts the alerts, the time and the
memory on real projects. Neither the database nor the .env file is read, nothing is saved.

The projects are untrusted: their code is only read, never run nor built. The working directory
must be outside this repository. The method and the results are in
docs/reference/detection-benchmark.md; no rule is written for an idiom of the benchmark.

``--rules DIR`` scans with other rules (a directory with ``opengrep/`` and ``default_rules.toml``,
from ``git archive <commit>`` for example), to tell the effect of the rules from the engine's.

Exit code: 0 measured, 2 usage or environment error (a scan that failed is never a score).
"""

import argparse
import csv
import json
import logging
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from load_test_scans import MemoryPeak

from security_review import ci_client
from security_review.config import Settings, get_settings
from security_review.engines import opengrep
from security_review.rules import rules_loader, scanner

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "src/security_review/rules"
MODES = {"file": False, "interfile": True}


@dataclass(frozen=True)
class Project:
    """A public repository, scanned at one commit."""

    repository: str
    commit: str


@dataclass(frozen=True)
class Benchmark(Project):
    """A version of the OWASP Benchmark: its expected results and the directory of its cases."""

    expected: str
    cases: str


BENCHMARKS = {
    "java": Benchmark(
        "OWASP-Benchmark/BenchmarkJava",
        "86d670ff5ef683a73ba81926c7ba69412e77d364",
        "expectedresults-1.2.csv",
        "src/main/java/org/owasp/benchmark/testcode",
    ),
    "python": Benchmark(
        "OWASP-Benchmark/BenchmarkPython",
        "f1291485808b66e20ddb6b01b10dc71b3df8c8ba",
        "expectedresults-0.1.csv",
        "testcode",
    ),
}

CORPUS = {
    "railsgoat": Project("OWASP/railsgoat", "f5951f13089d85c979de09e7da3c8c0fb982f94a"),
    "webgoat": Project("WebGoat/WebGoat", "f72e175d0ae3243b8b8a4bb2ea5f52df8956c0e7"),
    "juice-shop": Project("juice-shop/juice-shop", "2ce4a9b3f6eabb27affe2cdb80cee71958142ac2"),
    "dvwa": Project("digininja/DVWA", "5c41a21910ff71d9aabfa356193c2fb9af035661"),
    "pygoat": Project("adeyosemanputra/pygoat", "2aa4cc14f251e4a780e94e200aed6b36a5b15c21"),
    "petclinic": Project(
        "spring-projects/spring-petclinic", "3be767b4d6ebde5e331302c546d31a3e6884737c"
    ),
    "flask": Project("pallets/flask", "49943b5a94413a530761350f04e896f76e8d620e"),
    "eshoponweb": Project(
        "dotnet-architecture/eShopOnWeb", "4da8212117e87d808d4bbc7da6286fd2147ce606"
    ),
    "lobsters": Project("lobsters/lobsters", "3e3dd89f56a794515c5d1ae2d9c62aa621fce9b9"),
    "bookstack": Project("BookStackApp/BookStack", "173fd868bc41f676d291984c444b8acca4537c36"),
    "django": Project("django/django", "bb4be85f88aa6535bcebf2cf2f7ea5661d8b45b5"),
    "gitea": Project("go-gitea/gitea", "c2c8bb531e930cec5d34ccadbf60c64630bef492"),
    "express": Project("expressjs/express", "43fca52d28a422c8be48fd489cbd4f2d6152bab6"),
    "httpie": Project("httpie/cli", "5b604c37c6c67e18e7c3e9aee6c88a8c22b98345"),
    "black": Project("psf/black", "f958484d6643629abad0bed06a971d19e323ad3e"),
    "pip": Project("pypa/pip", "031a26a7839ac24c63f0197bd01473f8b98ab400"),
    "uvicorn": Project("encode/uvicorn", "2a9369d442e16d565f51f70d3520dfd7cfcbc87b"),
    "androgoat": Project("satishpatnayak/AndroGoat", "77996f239587a8ed2691629777374b5f4a364589"),
    "nowinandroid": Project("android/nowinandroid", "2982e63cb691ad49cd009aab43dc206fee6699c2"),
    "terragoat": Project("bridgecrewio/terragoat", "729f8da62c6a85ce4af5ad3d123de97776d954c4"),
    "terraform-aws-eks": Project(
        "terraform-aws-modules/terraform-aws-eks", "f057d60777dce405957db9afe9a22cac1783a365"
    ),
    "spring-boot": Project(
        "spring-projects/spring-boot", "f92bec5ab820fa1a8792bcae369f93748d67206e"
    ),
    "mattermost": Project("mattermost/mattermost", "9822009f4e66348d0fb9dfeee116f7a8a854ce2e"),
}

# CWE that also flag a test case of the CWE of the key: its children, and the parent 326 for 327
RELATED_CWES = {
    "CWE-330": {"CWE-338"},
    "CWE-94": {"CWE-95"},
    "CWE-78": {"CWE-77"},
    "CWE-79": {"CWE-80"},
    "CWE-327": {"CWE-326"},
    "CWE-328": {"CWE-916"},
}

# The clone reads neither the configuration of the user (credentials, filters) nor hooks
_GIT_ENV = {
    "PATH": os.environ.get("PATH", ""),
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_LFS_SKIP_SMUDGE": "1",
}


@dataclass(frozen=True)
class Case:
    """An expected result: a test case, its category and CWE, and whether it is vulnerable."""

    name: str
    category: str
    cwe: str
    vulnerable: bool


def _git(directory: Path, *args: str) -> str:
    """Run git in ``directory``, without hooks nor symbolic links.

    Raises:
        ValueError: If git fails.
    """
    options = ["-c", f"core.hooksPath={os.devnull}", "-c", "core.symlinks=false"]
    result = subprocess.run(
        ["git", *options, *args],
        cwd=directory,
        env=_GIT_ENV,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if result.returncode:
        raise ValueError(f"git {args[0]} failed in {directory}: {result.stderr[-500:]}")
    return result.stdout.strip()


def fetch(project: Project, directory: Path) -> Path:
    """Check out ``project`` at its pinned commit in ``directory``, unless it is already there."""
    if not (directory / ".git").is_dir():
        directory.mkdir(parents=True, exist_ok=True)
        _git(directory, "init", "--quiet")
    try:
        head = _git(directory, "rev-parse", "HEAD")
    except ValueError:  # no commit yet
        head = ""
    if head != project.commit:
        url = f"https://github.com/{project.repository}.git"
        _git(directory, "fetch", "--quiet", "--depth", "1", url, project.commit)
        _git(directory, "checkout", "--quiet", "--detach", "FETCH_HEAD")
    if _git(directory, "status", "--porcelain", "--untracked-files=no"):
        raise ValueError(f"{directory} was modified: delete it to clone it again")
    return directory


def read_expected(path: Path) -> list[Case]:
    """Read ``expectedresults-<version>.csv`` of the benchmark.

    Raises:
        ValueError: If it has no test case.
    """
    with path.open(encoding="utf-8", newline="") as file:
        rows = [row for row in csv.reader(file) if row and not row[0].startswith("#")]
    cases = [
        Case(row[0].strip(), row[1].strip(), f"CWE-{row[3].strip()}", row[2].strip() == "true")
        for row in rows
    ]
    if not cases:
        raise ValueError(f"No test case in {path}")
    return cases


def score(cases: Iterable[Case], found: Mapping[str, set[str]]) -> dict:
    """Score of the OWASP Benchmark: per category, then the average of the categories.

    Args:
        cases: The expected results.
        found: The CWEs of the findings of each test case, by its name. A case is flagged by the
            CWE of its category or one of RELATED_CWES, whatever the line.
    """
    counts: dict[str, Counter[tuple[bool, bool]]] = {}
    cwes: dict[str, str] = {}
    for case in cases:
        flagged = bool(found.get(case.name, set()) & {case.cwe, *RELATED_CWES.get(case.cwe, ())})
        counts.setdefault(case.category, Counter())[case.vulnerable, flagged] += 1
        cwes[case.category] = case.cwe
    categories = {}
    for name, count in sorted(counts.items()):
        real = count[True, True] + count[True, False]
        safe = count[False, True] + count[False, False]
        tpr = count[True, True] / real if real else 0.0
        fpr = count[False, True] / safe if safe else 0.0
        categories[name] = {
            "cwe": cwes[name],
            "vulnerable": real,
            "safe": safe,
            "tpr": tpr,
            "fpr": fpr,
            "score": tpr - fpr,
        }
    average = {
        key: sum(entry[key] for entry in categories.values()) / len(categories)
        for key in ("tpr", "fpr", "score")
    }
    return {**average, "categories": categories}


class _Notes(logging.Handler):
    """Keep what the engine logs during a scan: a second pass, a time limit, a fallback."""

    def __init__(self) -> None:
        super().__init__(logging.INFO)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        """Store the message."""
        self.messages.append(record.getMessage())


@contextmanager
def _dropped_rules() -> Iterator[Counter]:
    """Count what OpenGrep gave up during the scans, by type (``Out of memory``, ``Timeout``).

    A rule stopped by its memory limit reports nothing, the scan still succeeds and the engine
    does not log it: figures given without this count could hide lost findings.
    """
    dropped: Counter = Counter()
    run_pass = opengrep._run_pass

    def counted(*args: object) -> dict:
        """Run the pass and count its errors."""
        payload = run_pass(*args)
        for error in payload.get("errors") or []:
            if (kind := error.get("type")) in ("Out of memory", "Timeout"):
                dropped[kind] += 1
        return payload

    opengrep._run_pass = counted
    try:
        yield dropped
    finally:
        opengrep._run_pass = run_pass


def flat_rules(source: Path, directory: Path) -> int:
    """Copy the OpenGrep rules as the product does, one file per rule in one directory, and
    return their number."""
    files = sorted(source.rglob("*.yaml"))
    for file in files:
        shutil.copyfile(file, directory / file.name)
    return len(files)


def run_opengrep(files: list[dict], rules: Path, interfile: bool, jobs: int) -> dict:
    """Scan ``files`` with OpenGrep as a codebase scan does.

    Returns:
        The findings per path, the seconds, the peak memory (GiB) of this process and OpenGrep,
        the rules OpenGrep gave up on a file or on the project, and what the engine logged.

    Raises:
        opengrep.OpenGrepError: If the scan failed.
    """
    os.environ["SECREVIEW_OPENGREP_ENABLED"] = "true"
    os.environ["SECREVIEW_OPENGREP_BINARY"] = shutil.which("opengrep") or "opengrep"
    os.environ["SECREVIEW_OPENGREP_JOBS"] = str(jobs)
    os.environ["SECREVIEW_OPENGREP_INTERFILE"] = str(interfile).lower()
    get_settings.cache_clear()
    notes = _Notes()
    opengrep.logger.addHandler(notes)
    opengrep.logger.setLevel(logging.INFO)
    memory = MemoryPeak([os.getpid()])
    memory.start()
    started = time.monotonic()
    try:
        sources = [(file["path"], file["content"]) for file in files]
        with _dropped_rules() as dropped:
            found = opengrep.scan_files(sources, rules_dir=rules)
        seconds = time.monotonic() - started
    finally:
        peak = memory.stop()[0]
        opengrep.logger.removeHandler(notes)
    return {
        "found": found,
        "seconds": round(seconds, 1),
        "peak_gib": peak,
        "dropped": dict(dropped),
        "notes": notes.messages,
    }


def run_rules(files: list[dict], rules: Sequence[scanner.Rule]) -> tuple[dict, float]:
    """Scan ``files`` with the built-in rules: the findings per path, and the seconds."""
    started = time.monotonic()
    found = {}
    for file in files:
        language = ci_client.detect_language(file["path"])
        matches, _ = scanner.scan_content_detailed(file["content"], language or "", rules)
        if matches:
            found[file["path"]] = matches
    return found, round(time.monotonic() - started, 1)


def _cwes(found: Mapping[str, list[dict]], cases: str) -> dict[str, set[str]]:
    """CWEs of the findings of each test case, from the files of the ``cases`` directory."""
    return {
        Path(path).stem: {match["cwe"] for match in matches if match["cwe"]}
        for path, matches in found.items()
        if Path(path).parent == Path(cases)
    }


def measure_owasp(name: str, sources: Path, rules: Path, builtin, jobs: int) -> dict:
    """Scores of a benchmark: each engine alone, then both, without and with cross-file."""
    benchmark = BENCHMARKS[name]
    cases = read_expected(sources / benchmark.expected)
    files = ci_client.collect_sources(sources)["files"]
    by_rules, _ = run_rules(files, builtin)
    rule_cwes = _cwes(by_rules, benchmark.cases)
    result = {"cases": len(cases), "rules": score(cases, rule_cwes)}
    for mode, interfile in MODES.items():
        scan = run_opengrep(files, rules, interfile, jobs)
        found = _cwes(scan.pop("found"), benchmark.cases)
        both = {
            case.name: found.get(case.name, set()) | rule_cwes.get(case.name, set())
            for case in cases
        }
        result[mode] = scan | {"opengrep": score(cases, found), "both": score(cases, both)}
    return result


def _alerts(found: Mapping[str, list[dict]]) -> list[list]:
    """The findings as sorted ``[rule, path, line]`` lists, to compare two scans."""
    return sorted([m["rule_id"], path, m["line"]] for path, ms in found.items() for m in ms)


def measure_project(sources: Path, rules: Path, builtin, jobs: int, modes: Sequence[str]) -> dict:
    """Alerts, time and memory of the scans of a real project."""
    files = ci_client.collect_sources(sources)["files"]
    by_rules, seconds = run_rules(files, builtin)
    result = {
        "files": len(files),
        "lines": sum(file["content"].count("\n") for file in files),
        "request_mb": round(len(json.dumps({"files": files})) / 1e6, 1),
        "rules": {"seconds": seconds, "alerts": _alerts(by_rules)},
    }
    for mode in modes:
        scan = run_opengrep(files, rules, MODES[mode], jobs)
        result[mode] = scan | {"alerts": _alerts(scan.pop("found"))}
    return result


def _environment(rules: Path, count: int, jobs: int) -> dict:
    """What a published figure must be given with: date, commit, versions, machine."""
    version = subprocess.run(["opengrep", "--version"], capture_output=True, text=True, check=True)
    return {
        "date": datetime.now(UTC).strftime("%Y-%m-%d"),
        "commit": _git(ROOT, "rev-parse", "HEAD"),
        "rules": str(rules) if rules != RULES else "default",
        "opengrep_rules": count,
        "opengrep": version.stdout.strip(),
        "python": platform.python_version(),
        "cpus": os.cpu_count(),
        "jobs": jobs,
    }


def _warnings(scan: dict) -> list[str]:
    """What makes the figures of a scan incomplete."""
    return [f"{kind}: {count} rule(s) given up" for kind, count in scan["dropped"].items()] + scan[
        "notes"
    ]


def _print_owasp(name: str, result: dict) -> None:
    """Print the scores of a benchmark as a table."""
    print(f"\n{name}: {result['cases']} test cases")
    rows = [("built-in rules", result["rules"])]
    for mode in MODES:
        scan = result[mode]
        rows += [(f"OpenGrep, {mode}", scan["opengrep"]), (f"both, {mode}", scan["both"])]
        print(
            f"  {mode}: {scan['seconds']} s, {scan['peak_gib']} GiB", *_warnings(scan), sep="\n  "
        )
    for label, entry in rows:
        print(f"  {label:22} {entry['tpr']:6.1%} {entry['fpr']:6.1%} {entry['score']:7.1%}")
    for category, entry in result["interfile"]["both"]["categories"].items():
        without = result["file"]["both"]["categories"][category]
        print(
            f"    {category:14} {entry['cwe']:8} {entry['tpr']:6.1%} {entry['fpr']:6.1%} "
            f"{entry['score']:7.1%} (file: {without['score']:7.1%})"
        )


def _print_project(name: str, result: dict, modes: Sequence[str]) -> None:
    """Print the figures of a real project as a line per scan."""
    print(f"\n{name}: {result['files']} files, {result['lines']} lines, {result['request_mb']} MB")
    print(f"  rules: {len(result['rules']['alerts'])} alerts, {result['rules']['seconds']} s")
    for mode in modes:
        scan = result[mode]
        print(
            f"  {mode}: {len(scan['alerts'])} alerts, {scan['seconds']} s, {scan['peak_gib']} GiB"
        )
        for note in _warnings(scan):
            print(f"    {note}")


def _parser() -> argparse.ArgumentParser:
    """Options of the command."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    owasp = commands.add_parser("owasp", help="scores of the OWASP Benchmark")
    owasp.add_argument("names", nargs="*", metavar="LANGUAGE", help="java, python (default: both)")
    corpus = commands.add_parser("corpus", help="alerts, time and memory on real projects")
    corpus.add_argument("names", nargs="*", metavar="PROJECT", help=", ".join(CORPUS))
    corpus.add_argument("--mode", choices=[*MODES, "both"], default="both")
    for command in (owasp, corpus):
        command.add_argument("--workdir", required=True, help="where the projects are cloned")
        command.add_argument("--jobs", type=int, default=2, help="OpenGrep jobs (default: 2)")
        command.add_argument("--rules", type=Path, default=RULES, help="other rules to measure")
        command.add_argument("--output", type=Path, help="also write the figures to this file")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the measures and return the exit code."""
    args = _parser().parse_args(argv)
    known = BENCHMARKS if args.command == "owasp" else CORPUS
    names = args.names or list(known)
    # Never the settings of the developer: neither their database nor their engine options
    Settings.model_config["env_file"] = None
    for name in [name for name in os.environ if name.upper().startswith("SECREVIEW_")]:
        del os.environ[name]
    try:
        if unknown := set(names) - set(known):
            raise ValueError(f"Unknown: {', '.join(sorted(unknown))}")
        workdir = Path(args.workdir).resolve()
        if workdir.is_relative_to(ROOT):
            raise ValueError("--workdir must be outside this repository")
        pack = rules_loader.parse_pack(
            (args.rules / "default_rules.toml").read_text(encoding="utf-8"), "rules"
        )
        if pack.errors:
            raise ValueError("; ".join(pack.errors[:5]))
        with tempfile.TemporaryDirectory(prefix="secreview-rules-") as temporary:
            rules = Path(temporary)
            count = flat_rules(args.rules / "opengrep", rules)
            document = {"environment": _environment(args.rules, count, args.jobs), "results": {}}
            print(json.dumps(document["environment"]))
            for name in names:
                sources = fetch(known[name], workdir / name)
                if args.command == "owasp":
                    result = measure_owasp(name, sources, rules, pack.rules, args.jobs)
                    _print_owasp(name, result)
                else:
                    modes = list(MODES) if args.mode == "both" else [args.mode]
                    result = measure_project(sources, rules, pack.rules, args.jobs, modes)
                    _print_project(name, result, modes)
                document["results"][name] = result
                if args.output:  # after each project: a long run that stops keeps its figures
                    args.output.write_text(json.dumps(document, indent=1) + "\n")
    except (ValueError, OSError, subprocess.SubprocessError, opengrep.OpenGrepError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
