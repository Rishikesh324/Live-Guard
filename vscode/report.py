"""Run the packaged scanner on saved Python files, writing one selected format."""
import contextlib
import json
import logging
import os
from pathlib import Path
import sys

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root if (root / "llm_sast").is_dir() else root.parent))
from llm_sast.config import ScanConfig
from llm_sast.report import generate_html_report, generate_json_report
from llm_sast.scanner import Scanner
from llm_sast.sarif import generate_sarif_report


def main(target, destination, selection=None):
    paths = None
    if selection is not None:
        if selection != "--selected":
            raise ValueError("Unknown scan mode")
        paths = json.loads(Path(target).read_text(encoding="utf8"))
        if not isinstance(paths, list) or not paths or not all(
                isinstance(p, str) and Path(p).is_absolute() and Path(p).suffix.lower() == ".py" for p in paths):
            raise ValueError("Select one or more local Python files")
    elif not Path(target).is_dir():
        raise ValueError("Workspace folder is unavailable")
    writer = {".sarif": generate_sarif_report, ".html": generate_html_report, ".json": generate_json_report}[Path(destination).suffix]
    logging.disable(logging.CRITICAL)
    with open(os.devnull, "w", encoding="utf8") as sink, contextlib.redirect_stdout(sink):
        result = Scanner(ScanConfig(target_path=target)).run(selected_files=paths)
    writer(result, destination)
    if paths is not None:
        generate_json_report(result, str(Path(destination).with_suffix(".json")))
    print(json.dumps(dict(files=result.files_parsed, findings=result.total_findings,
                          errors=result.parse_errors + len(result.detection_result.errors) + int(not result.files_scanned))))


if __name__ == "__main__":
    main(*sys.argv[1:])
