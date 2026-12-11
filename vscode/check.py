"""One private stdin/stdout exchange per document revision."""
import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root if (root / "llm_sast").is_dir() else root.parent))
from llm_sast.live import analyze

source = sys.stdin.buffer.read().decode("utf-8").replace("\r\n", "\n")
print(json.dumps(analyze(source)))
