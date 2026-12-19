<p align="center">
  <img src="vscode/icon.png" width="88" height="88" alt="Live Guard shield">
</p>

<h1 align="center">Live Guard for Python</h1>

<p align="center">
  Trace untrusted input through Python code to OpenAI, Anthropic and Gemini requests.
</p>

<p align="center">
  <a href="https://github.com/Rishikesh324/Live-Guard/actions/workflows/verify.yml"><img alt="Verification on main" src="https://github.com/Rishikesh324/Live-Guard/actions/workflows/verify.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/Rishikesh324/Live-Guard/releases/latest"><img alt="GitHub release" src="https://img.shields.io/github/v/release/Rishikesh324/Live-Guard?color=23856d"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-315266"></a>
</p>

<p align="center">
  <a href="https://github.com/Rishikesh324/Live-Guard/releases/latest/download/LiveGuard.vsix"><strong>Download the VS Code extension</strong></a> ·
  <a href="vscode/README.md">Editor guide</a> ·
  <a href="#command-line">CLI</a> ·
  <a href="CHANGELOG.md">Release notes</a>
</p>

Live Guard analyzes Python syntax locally. It follows values across assignments, methods and helper calls, then shows the lines behind each finding. Scans require no API key, model server or execution of the application.

## Get started

1. Install desktop VS Code 1.85 or later and Python 3.11 or later.
2. Download [LiveGuard.vsix](https://github.com/Rishikesh324/Live-Guard/releases/latest/download/LiveGuard.vsix). In VS Code, open **Extensions → … → Install from VSIX** and select the file.
3. Open a Python file and select the shield in the Activity Bar. Expand a finding to follow the input to the request. Use **Preview fix** where available to inspect the proposed edit.

For a first scan, open [the example project](sample_projects/vulnerable_app) as source code. The fixture uses fictional data. If VS Code cannot find Python, set **Live Guard: Python** to the interpreter's absolute path.

## Follow a finding

```python
def build_instructions(topic):
    return f"Summarize {topic}"

topic = input("Topic: ")
instructions = build_instructions(topic)
client.responses.create(model="example", instructions=instructions, input="Start", max_output_tokens=200)
```

Live Guard reports **LLM-SEC-002 · Prompt Injection Risk** at the request. The trace shows how the user's topic becomes part of the trusted instructions, including the helper that formats it.

Keep the instruction fixed and pass the topic as user content. Validate that content for your application.

```python
client.responses.create(
    model="example",
    instructions="Summarize the user's topic.",
    input=topic,
    max_output_tokens=200,
)
```

## Choose a scan

| Task | Where to start |
| --- | --- |
| Review unsaved edits | Open the Live Guard sidebar or **View → Problems**. |
| Compare saved files | Select **Scan files and view report…** in the sidebar. |
| Follow imports across a project | Run **Live Guard: Export Project Security Report** from the Command Palette. |
| Check a repository in CI | Run the CLI and collect the SARIF report. |

The nine core rules cover prompt construction, embedded credentials, sensitive data, tool permissions, output handling and resource limits. [Analysis and coverage](docs/analysis.md) explains what each scan can follow and where manual review is needed.

## Command line

Run from a checkout with Python 3.11 or later. The scanner uses the Python standard library.

```sh
python -m llm_sast.main ./src --json --html --sarif --output-dir ./reports
```

Replace `./src` with a Python file or directory. Exit code **0** means the scan completed without high or critical findings, **1** indicates high or critical findings, and **2** signals an incomplete scan or invalid target. Check coverage before acting on a report.

## Privacy and accuracy

The optional assistant contacts a local model server only when requested. Review source excerpts before sharing them. HTML and JSON reports can contain local paths. See [security guidance](SECURITY.md) for report handling and private disclosure.

The [benchmark results](datasets/README.md) cover synthetic Python projects and pinned SDK examples. Misses and false alarms remain possible. The [release checks](datasets/BLIND.md#current-release-policy) protect previously matched issue locations and verified source-to-sink paths.

## Project resources

- [Contributing and local setup](CONTRIBUTING.md) · [Roadmap](ROADMAP.md) · [License](LICENSE)
- [VS Code extension](vscode/) · [Analysis engine](llm_sast/) · [Scan fixtures](sample_projects/)
- [Report a bug](https://github.com/Rishikesh324/Live-Guard/issues/new/choose) · [Release verification](PUBLISHING.md)
