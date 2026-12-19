"""Validate the immutable VSIX and write its public release checksum."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from xml.etree import ElementTree
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


def prepare(root, tag, destination):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Expected a stable version tag such as v2.0.0")
    version = tag[1:]
    notes = root / "docs" / "releases" / f"{version}.md"
    if not notes.is_file() or not notes.read_text(encoding="utf8").strip():
        raise ValueError("Missing release notes")
    package = json.loads((root / "vscode" / "package.json").read_text(encoding="utf8"))
    artifact = root / "LiveGuard.vsix"
    with ZipFile(artifact) as archive:
        if archive.testzip() or len(archive.namelist()) != len(set(archive.namelist())):
            raise ValueError("Damaged VSIX or duplicate entries")
        if package["version"] != version or json.loads(archive.read("extension/package.json")) != package:
            raise ValueError("Tag, extension source and packaged metadata must match")
        manifest = ElementTree.fromstring(archive.read("extension.vsixmanifest"))
        identity = manifest.find("./{*}Metadata/{*}Identity")
        if (identity is None or identity.get("Version") != version
                or identity.get("Id") != package["name"] or identity.get("Publisher") != package["publisher"]):
            raise ValueError("Unexpected VSIX manifest identity")
    destination.mkdir(parents=True, exist_ok=True)
    result = destination / "SHA256SUMS"
    result.write_text(f"{sha256(artifact.read_bytes()).hexdigest()}  {artifact.name}\n",
                      encoding="ascii", newline="\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    print(prepare(ROOT, args.tag, args.output_dir).read_text(encoding="ascii"), end="")
