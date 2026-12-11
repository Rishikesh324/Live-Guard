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


def main(target, destination):
    if not Path(target).is_dir():
        raise ValueError("Workspace folder is unavailable")
    writer = {".html": generate_html_report, ".json": generate_json_report}[Path(destination).suffix]
    logging.disable(logging.CRITICAL)
    with open(os.devnull, "w", encoding="utf8") as sink, contextlib.redirect_stdout(sink):
        result = Scanner(ScanConfig(target_path=target)).run()
    writer(result, destination)
    print(json.dumps(dict(files=result.files_parsed, findings=result.total_findings,
                          errors=result.parse_errors + len(result.detection_result.errors))))


if __name__ == "__main__":
    main(*sys.argv[1:])
