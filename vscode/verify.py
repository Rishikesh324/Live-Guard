"""Run the packaged extension in an isolated desktop VS Code test profile."""
import os
import shutil
import subprocess
import tempfile
import sys
import zipfile
from pathlib import Path

folder = Path(__file__).resolve().parent
locations = [
    Path(os.environ.get("LIVE_GUARD_CODE", "")),
    Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/Microsoft VS Code/Code.exe",
    Path.home() / "AppData/Local/Programs/Microsoft VS Code/Code.exe",
    Path(os.environ.get("ProgramFiles", "")) / "Microsoft VS Code/Code.exe",
]
cli = shutil.which("code")
if cli:
    locations.append(Path(cli).resolve().parents[1] / "Code.exe" if sys.platform == "win32" else Path(cli))
editor = next((path for path in locations if path.is_file()), None)
if not editor:
    raise SystemExit("Could not locate desktop VS Code. Install VS Code or add its CLI to PATH.")

with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
    root = Path(temp)
    artifact = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else folder.parent / "LiveGuard.vsix"
    with zipfile.ZipFile(artifact) as package:
        package.extractall(root)
    marker = root / "passed"
    command = [str(editor), "--disable-updates", "--disable-telemetry", "--skip-welcome",
               "--user-data-dir", str(root / "profile"), "--extensions-dir", str(root / "extensions"),
               "--extensionDevelopmentPath=" + str(root / "extension"),
               "--extensionTestsPath=" + str(folder / "test.js")]
    print("Checking diagnostics, flow trace, quick fix and live updates in a temporary VS Code window.")
    try:
        result = subprocess.run(command, env=dict(os.environ, LIVE_GUARD_TEST_MARKER=str(marker)), timeout=75)
    except subprocess.TimeoutExpired:
        raise SystemExit("The editor test timed out. Inspect the extension host logs.")
    if result.returncode or not marker.exists():
        raise SystemExit(f"Desktop checks did not finish. VS Code exit code {result.returncode}.")
    print("PASS - VS Code detected the fixture findings, applied the fix and refreshed the findings.")
