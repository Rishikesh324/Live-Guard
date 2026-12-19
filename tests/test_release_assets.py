"""The version tag must describe the exact archive that passed the desktop check."""
from hashlib import sha256
import json
from zipfile import ZipFile

import pytest

from llm_sast import __version__
from tools import release_assets


def test_release_checksum_is_portable_and_covers_the_shipped_vsix(tmp_path):
    root = release_assets.ROOT
    checksum = release_assets.prepare(root, "v" + __version__, tmp_path)
    digest = sha256((root / "LiveGuard.vsix").read_bytes()).hexdigest()
    assert checksum.read_bytes() == f"{digest}  LiveGuard.vsix\n".encode("ascii")


@pytest.mark.parametrize("version", ["latest", "v1", "../v2.0.0", "v2.0.0-rc1", "v2.0.0\n"])
def test_invalid_tags_cannot_select_a_file(tmp_path, version):
    with pytest.raises(ValueError, match="stable"):
        release_assets.prepare(tmp_path, version, tmp_path)
    assert not (tmp_path / "SHA256SUMS").exists()


@pytest.mark.parametrize("error", ["missing notes", "metadata", "tag", "manifest"])
def test_mismatched_release_metadata_fails_before_writing(tmp_path, error):
    (tmp_path / "vscode").mkdir()
    notes = tmp_path / "docs" / "releases" / "1.0.0.md"
    notes.parent.mkdir(parents=True)
    if error != "missing notes":
        notes.write_text("Example release", encoding="utf8")
    spec = {"version": "2.0.0" if error == "tag" else "1.0.0"}
    (tmp_path / "vscode" / "package.json").write_text(json.dumps(spec), encoding="utf8")
    if error == "metadata":
        spec["publisher"] = "changed"
    with ZipFile(tmp_path / "LiveGuard.vsix", "w") as archive:
        archive.writestr("extension/package.json", json.dumps(spec))
        archive.writestr("extension.vsixmanifest", '<PackageManifest Version="1.0.0"><Metadata>'
                         '<Identity Version="2.0.0"/></Metadata></PackageManifest>')
    with pytest.raises(ValueError):
        release_assets.prepare(tmp_path, "v1.0.0", tmp_path)
    assert not (tmp_path / "SHA256SUMS").exists()
