"""Run local phase gates. Never execute scanned applications or upload reports."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from llm_sast import __version__
from llm_sast.live import analyze
from llm_sast.parser import parse_directory
from llm_sast.detector import detect
from vscode import build


def run(*command):
    subprocess.run(command, cwd=ROOT, check=True)


def measure(fn, samples):
    fn()
    values = []
    for _ in range(samples):
        start = time.perf_counter()
        fn()
        values.append(1000 * (time.perf_counter() - start))
    return round(statistics.median(values), 2)


def validate_package():
    if build.package["version"] != __version__:
        raise SystemExit("Python and VSIX versions differ")
    with tempfile.TemporaryDirectory() as temp:
        build.target = Path(temp) / "candidate.vsix"
        build.build()
        with ZipFile(ROOT / "LiveGuard.vsix") as shipped, ZipFile(build.target) as built:
            if any(len(z.namelist()) != len(set(z.namelist())) for z in (shipped, built)):
                raise SystemExit("Duplicate package entry")
            if set(shipped.namelist()) != set(built.namelist()) or any(
                built.read(name) != shipped.read(name) for name in built.namelist()
            ):
                raise SystemExit("Stale VSIX. Run python vscode/build.py and validate again.")
        secret = "fictional-check-only"
        sample = Path(temp) / "privacy.py"
        sample.write_text(f'api_key = "{secret}"\n', encoding="utf8")
        for ext in ["json", "html", "sarif"]:
            report = sample.with_suffix("." + ext)
            run(sys.executable, "-I", "-B", "-S", "vscode/report.py", sample.parent, report)
            if secret in report.read_text(encoding="utf8"):
                raise SystemExit("Credential present in report")


def validate_cached(directory):
    """Reproduce each CI dataset comparison from the supplied blob maps."""
    def check(script, filename, *args):
        run(sys.executable, "-B", "datasets/" + script, *args, "--cache", directory / filename)

    check("check_sdk.py", "sdk-cache.json")
    check("independent.py", "independent-v2.json", "--check", "datasets/expected-v2.json")
    check("fresh.py", "fresh.json", "--check", "datasets/fresh-loops.json")
    check("unseen.py", "unseen.json", "--check", "datasets/unseen-conditions.json")
    check("unseen.py", "holdout.json", "--holdout", "--check", "datasets/holdout-resources.json")
    for split, reference in (("initial", "current"), ("reserved", "reserved-scopes"),
                             ("followup", "followup-protocols")):
        check("external.py", f"external-{split}.json", split,
              "--check", f"datasets/external-{reference}.json")
    for split, prefix in (("baseline", "blind"), ("confirmation", "confirmation"), ("transfer", "transfer")):
        check("blind.py", f"blind-{split}.json", split, "--check", f"datasets/{prefix}-current.json")
    run(sys.executable, "-B", "datasets/pysa_review.py", "--validate", "--cache-dir", directory)
    run(sys.executable, "-B", "datasets/reconcile.py", "--cache-dir", directory,
        "--check", "datasets/pysa-reachable-current.json")
    run(sys.executable, "-B", "datasets/locations.py", "--cache-dir", directory,
        "--check", "datasets/pysa-locations.json", "--placement-check", "datasets/pysa-placement.json")
    run(sys.executable, "-B", "datasets/contracts.py", "--cache-dir", directory,
        "--check", "datasets/pysa-contracts.json")


def release_checks(directory):
    """Run all tag comparisons and report every failure, even after the first."""
    checks = {
        "dependencies": ("-m", "pip", "check"),
        "reserved": ("datasets/external.py", "reserved", "--check",
                     "datasets/external-reserved-before.json", "--cache", directory / "external-reserved.json"),
        "project accuracy and retention": ("datasets/compare.py", "--release", "--guard", "--cache-dir", directory),
    }
    failed = []
    for name, command in checks.items():
        try:
            run(sys.executable, "-B", *command)
        except subprocess.CalledProcessError:
            failed.append(name)
    if failed:
        raise SystemExit("Release checks failed for " + ", ".join(failed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", type=Path, help="Also check offline dataset caches")
    parser.add_argument("--release-checks", action="store_true",
                        help="Reproduce all cached evaluations and tag comparisons (default cache: tmp)")
    args = parser.parse_args()
    cache_dir = args.cache_dir.resolve() if args.cache_dir is not None else None
    if args.release_checks and cache_dir is None:
        cache_dir = ROOT / "tmp"
    os.chdir(ROOT)
    run(sys.executable, "-B", "-m", "pytest", "-q", "tests", "--tb=short", "-p", "no:cacheprovider")
    run(sys.executable, "-B", "datasets/evaluate.py")
    run(sys.executable, "-B", "tools/stress.py")
    for directory in ["vscode", "live_extension", "web/static"]:
        for script in sorted(Path(directory).glob("*.js")):
            run("node", "--check", str(script))
    validate_package()
    fixture = Path("sample_projects/vulnerable_app")
    source = (fixture / "openai_app.py").read_text(encoding="utf8")

    def project():
        files = parse_directory(str(fixture))
        result = detect(files)
        if result.errors or result.files_analyzed != 5:
            raise SystemExit("Incomplete benchmark")
        return result.total_findings

    print(json.dumps(dict(python=sys.version.split()[0], platform=sys.platform,
                          findings=project(), editor_ms=measure(lambda: analyze(source), 21),
                          project_ms=measure(project, 9))))
    if cache_dir is not None:
        validate_cached(cache_dir)
    if args.release_checks:
        release_checks(cache_dir)


if __name__ == "__main__":
    main()
