"""Run local phase gates. Never execute scanned applications or upload reports."""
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


def main():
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


if __name__ == "__main__":
    main()
