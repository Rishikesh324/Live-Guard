# Live Guard for Python

Live Guard reviews Python applications that call OpenAI, Anthropic or Google Gemini. It shows where external input reaches a model request, flags input that changes trusted instructions, and links the relevant source lines in VS Code. The analyzer runs locally using Python's AST. Scanning does not execute the application or require provider credentials.

## Install and review your project

1. Install desktop VS Code 1.85 or later and Python 3.11 or later. Check the interpreter from a terminal with `python --version` (or `python3 --version`).
2. Download [LiveGuard.vsix](https://github.com/Rishikesh324/Live-Guard/raw/refs/heads/main/LiveGuard.vsix). In VS Code open Extensions, select **… → Install from VSIX**, and select the file.
3. Open a local project folder and a Python file. Click the Live Guard shield or open **View → Problems**. Expand a finding to see its line, rule, severity and remediation. Follow a flow to the source line that introduced the input.
4. Use **Preview fix** on a supported finding and inspect the diff before applying it. VS Code Undo restores the previous text. A credential replacement requires setting the named environment variable before running your application.
5. To review individual files, choose **Scan files and view report…** in the shield sidebar. Select one or more saved Python files to open a combined report inside VS Code. The save icon exports HTML or JSON.
6. To scan saved files across the folder, run **Live Guard: Export Project Security Report** from the Command Palette. Select HTML for a readable report or JSON for processing. The report includes file coverage, analysis errors, severity, OWASP mappings and a heuristic project score.

If the status bar asks for Python, set **Live Guard: Python** in User Settings to the interpreter's absolute path and run **Live Guard: Check Current File**. Check [the extension guide](vscode/README.md) for limits and optional model guidance.

## What the analyzer checks

| Integration pattern | Evidence and primary reference |
| --- | --- |
| Untrusted prompt construction | Single-file input and assignment traces, including system and developer messages. OWASP LLM01:2025 |
| Embedded credentials, sensitive context, prompt logging | Literal keys, sensitive variable names, PII patterns and unredacted logging. LLM02:2025. Sensitive references in trusted instructions can also trigger LLM07:2025 |
| Model output used by another operation | Recognized model-response variables reaching execution, SQL or other sensitive sinks. LLM05:2025 |
| Broad tool permissions | Tool declarations and selection settings requiring permission review. LLM06:2025 |
| Unbounded consumption | Model requests in unconditional loops and missing recognized output limits. LLM10:2025 |

The nine core rules run both in the editor and in project scans. The editor also shows informational prompt and agent paths and a supplementary SQL interpolation check. Project reports summarize the core rules. File-by-file analysis cannot resolve cross-file data flow, dynamic dispatch or every validation function. A clean scan means the enabled rules found no match in the parsed files. Use the [2025 OWASP taxonomy](https://genai.owasp.org/llm-top-10/) to interpret the references.

## Command line and dashboard

From the repository root, scan one file or directory:

```sh
python -m llm_sast.main ./your_project --json --html --output-dir ./reports
```

The CLI returns 0 for a completed scan without critical or high findings, 1 when it finds critical or high risks, and 2 for an incomplete scan or invalid target. The optional dashboard accepts pasted or uploaded Python files. Start it with `python -m pip install -r requirements.txt` followed by `python run.py`. The existing browser editor integration remains available through `python live_guard.py`.

## Research and verification

This repository implements the single-file Python framework described in [the project paper](IEEE.pdf), *Semantic Flow Analysis Framework for Mitigating Security Misconfigurations in Large Language Model API Integrations*. The paper's Flask case study is covered by a regression test, alongside equivalent OpenAI Responses, Anthropic and Gemini instruction arguments.

The checked-in five-file vulnerable fixture produced **41 findings** in this release, comprising **14 critical, 11 high and 16 medium**. The paper reports **12 critical, 18 high and 11 medium**. Its reported F1 of 0.951 and 92% fix-resolution rate belong to the experiment in the paper. The original per-finding annotations, baseline tool configurations and fix adjudications are unavailable here for independent reproduction.

```sh
python -m pip install -r requirements.txt
python -m pytest -q
python datasets/evaluate.py
python -m llm_sast.main sample_projects/vulnerable_app --json --html
python vscode/build.py
python vscode/verify.py
```

The evaluation script measures the named rule in each labeled positive/negative pair. These small regression fixtures measure known behavior. The final command launches a disposable desktop VS Code profile and checks the packaged extension. On Linux, point `LIVE_GUARD_CODE` at the VS Code executable if needed and provide a display or use `xvfb-run -a`.

The [publishing guide](PUBLISHING.md) covers the first Marketplace listing and subsequent updates. Source and extension are distributed under the [MIT License](LICENSE).
