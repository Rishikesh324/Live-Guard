"""Build the offline VSIX using only the Python standard library."""
import json
import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

folder = Path(__file__).resolve().parent
root = folder.parent
package = json.loads((folder / "package.json").read_text(encoding="utf8"))
target = root / "LiveGuard.vsix"
if __name__ == "__main__" and os.environ.get("LIVE_GUARD_MARKETPLACE") == "1":
    publisher = input("Enter your Marketplace publisher ID: ").strip()
    name = input(f"Extension ID (press Enter for {package['name']}): ").strip() or package["name"]
    if not all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]*", value) for value in (publisher, name)):
        raise SystemExit("Use letters, numbers and hyphens for both IDs.")
    package.update(publisher=publisher, name=name)
    target = root / "LiveGuard-Marketplace.vsix"
manifest = f"""<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
<Metadata>
<Identity Language="en-US" Id="{package['name']}" Version="{package['version']}" Publisher="{package['publisher']}"/>
<DisplayName>{package['displayName']}</DisplayName>
<Description xml:space="preserve">{package['description']}</Description>
<Categories>Linters</Categories>
<Tags>{','.join(package['keywords'])}</Tags>
<GalleryFlags>Public</GalleryFlags>
<Icon>extension/icon.png</Icon>
<License>extension/LICENSE.txt</License>
<Properties>
<Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="https://github.com/Rishikesh324/Live-Guard"/>
<Property Id="Microsoft.VisualStudio.Services.Links.Support" Value="https://github.com/Rishikesh324/Live-Guard/issues"/>
<Property Id="Microsoft.VisualStudio.Services.Links.GitHub" Value="https://github.com/Rishikesh324/Live-Guard"/>
<Property Id="Microsoft.VisualStudio.Code.Engine" Value="{package['engines']['vscode']}"/>
<Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="ui"/>
</Properties>
</Metadata>
<Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>
<Dependencies/>
<Assets>
<Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>
<Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true"/>
<Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/icon.png" Addressable="true"/>
<Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE.txt" Addressable="true"/>
</Assets></PackageManifest>"""
types = """<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="vsixmanifest" ContentType="text/xml"/>
<Default Extension="json" ContentType="application/json"/>
<Default Extension="js" ContentType="application/javascript"/>
<Default Extension="svg" ContentType="image/svg+xml"/>
<Default Extension="png" ContentType="image/png"/>
<Default Extension="py" ContentType="text/plain"/>
<Default Extension="md" ContentType="text/markdown"/>
<Default Extension="txt" ContentType="text/plain"/>
</Types>"""
def build():
    files = {
        "[Content_Types].xml": types.encode(),
        "extension.vsixmanifest": manifest.encode(),
        "extension/package.json": json.dumps(package, indent=2).encode(),
        "extension/LICENSE.txt": (root / "LICENSE").read_bytes(),
    }
    for name in ("extension.js", "project.js", "report.py", "review.js", "assistant.js", "shield.svg", "icon.png", "check.py", "README.md"):
        files["extension/" + name] = (folder / name).read_bytes()
    for module in sorted((root / "llm_sast").glob("*.py")):
        files["extension/llm_sast/" + module.name] = module.read_bytes()
    with NamedTemporaryFile(dir=target.parent, suffix=".tmp", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        with ZipFile(temporary, "w") as archive:
            for name, data in files.items():
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                if not name.endswith(".png"):
                    data = data.replace(b"\r\n", b"\n")
                archive.writestr(info, data, compress_type=ZIP_DEFLATED)
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    print("Created", target)


if __name__ == "__main__":
    build()
