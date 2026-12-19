# Live Guard for Python

Live Guard reviews Python applications that call OpenAI, Anthropic or Google Gemini. It shows where external input reaches a model request, flags input that changes trusted instructions, and links the relevant source lines in VS Code. The analyzer runs locally using Python's AST. Scanning does not execute the application or require provider credentials.

## Install and review your project

1. Install desktop VS Code 1.85 or later and Python 3.11 or later. Check the interpreter from a terminal with `python --version` (or `python3 --version`).
2. Download [LiveGuard.vsix](LiveGuard.vsix). In VS Code open Extensions, select **… → Install from VSIX**, and select the file.
3. Open a local project folder and a Python file. Click the Live Guard shield or open **View → Problems**. Expand a finding to see its line, rule, severity and remediation. Follow a flow to the source line that introduced the input.
4. Use **Preview fix** on a supported finding and inspect the diff before applying it. VS Code Undo restores the previous text. A credential replacement requires setting the named environment variable before running your application.
5. To review individual files, choose **Scan files and view report…** in the shield sidebar. Select one or more saved Python files to open a combined report inside VS Code. The save icon exports HTML or JSON.
6. To scan saved files across the folder, run **Live Guard: Export Project Security Report** from the Command Palette. Select HTML for reading, JSON for processing or SARIF for code scanning. The report includes file coverage, analysis errors, severity, OWASP mappings and a heuristic project score.

If the status bar asks for Python, set **Live Guard: Python** in User Settings to the interpreter's absolute path and run **Live Guard: Check Current File**. Check [the extension guide](vscode/README.md) for limits and optional model guidance.

## What the analyzer checks

The Live Guard 2.0.0 candidate classifies findings using the [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/). The [2025 edition](https://genai.owasp.org/llm-top-10/) supplies the historical labels for the paper and older reports.

| Integration pattern | 2026 category | 2025 ID |
| --- | --- | --- |
| Untrusted input reaching model instructions | LLM01 Prompt Injection | LLM01 |
| Embedded credentials, private context or prompt logging | LLM02 Sensitive Information Disclosure | LLM02 |
| Broad tool permissions and agent actions | LLM03 Excessive Agency | LLM06 |
| Unconditional request loops or missing output limits | LLM06 Unbounded Consumption | LLM10 |
| Sensitive references in trusted instructions | LLM08 Hidden Context Exposure | LLM07 System Prompt Leakage |
| Unvalidated model output reaching a sensitive operation | LLM10 Improper Output Handling | LLM05 |

The 2026 Hidden Context Exposure category covers more than system prompts. Live Guard checks the trusted-instruction case. The taxonomy lists ten categories. The current rules address the six patterns above, five of which appear in the five-file benchmark.

JSON exports use `scan_metadata.owasp_edition` and `owasp_category` for the current classification. `owasp_category_2025` preserves the historical label on the same finding. Count each alert once. For older exports, parse the year-qualified label or pass `edition=2025` to `owasp_from_string` when reading a bare ID.

The nine core rules run both in the editor and in project scans. The editor also shows informational prompt and agent paths and a supplementary SQL interpolation check. Project reports summarize the core rules. Saved-project scans can follow arguments and return values through unambiguous local functions, including selected cross-file imports. Live checks use only the active document. A high prompt alert indicates evidence of input reaching an instruction. Ordinary external content is a review item. Dynamic prompt construction with unresolved ownership is low severity. Model output traces start at the response and end at a sensitive operation. A clean scan means the enabled rules found no match in the parsed files.

The 2.0 candidate also follows selected HTTP clients, database result reads, search and retrieval APIs, tool replies, uploads and command-line arguments. [Receiver models](llm_sast/origins.py) use import names and known constructors. The analyzer distinguishes matching scanner verdicts on accepted paths from an unused validation result. Runtime overrides and arbitrary mutation require manual review. See the [per-case comparisons](datasets/README.md) for false alarms and misses.

Local method analysis follows inherited implementations, bound callbacks and selected `super()` calls. The analyzer tracks writes on entry and cleanup for synchronous and asynchronous context managers, including selected `contextlib` wrappers and exit stacks. Short-circuit expressions preserve both skipped and evaluated effects when the condition is unknown. Generator-based managers, dynamic callback ordering and async scheduling still require review.

### Candidate status

The 2.0.0 draft passes local functional checks. The [78-project comparison](datasets/README.md#first-control-flow-holdout-results) and [release constraints](datasets/BLIND.md#direct-placement-and-conflicting-release-criteria) cover the latest changes. The [paired evaluation](datasets/BLIND.md#reserved-pysa-modules) reports restored Pysa confirmation recall. Higher false-positive counts on the confirmation and transfer groups block release. The [path review](datasets/BLIND.md#mapping-precision) also records a newly reported sink with an upstream issue at its caller. The [caller analysis](datasets/BLIND.md#reconciliation-by-sink-reachability) independently checks the source and sink of issues placed on calling code. First-run results and repeat measurements are recorded separately. The [additional third-party evaluations](datasets/README.md#external-call-and-literal-flow-labels) cover local call edges and literal propagation. These synthetic checks do not measure production vulnerability detection. External protocol implementations, ambiguous dynamic bases and decorated closures can still cause misses.

When a helper receives an object containing external input, the trace can now include the call that passed the object. Live Guard looks for a unique matching argument or receiver, keeps the original finding at the request and falls back to the existing trace when the evidence is ambiguous. See the [caller attribution results](datasets/BLIND.md#exact-caller-attribution).

### Python callbacks and loops

Live Guard follows lambdas, callable objects and methods on local classes. It can resolve a class built with `type(name, bases, namespace)` when the name, bases and method table are known. Captured variables and the receiver of a method are tracked separately. Review custom metaclasses, decorators and runtime changes to method tables manually.

For short literal lists, tuples and built-in integer ranges, the analyzer can follow up to eight iterations in order. This distinguishes a value used inside the loop from the value left after it finishes. For longer known nonempty loops it analyzes the first pass before merging later passes. When the iteration count is unknown, it keeps the possibility that the loop never ran. See the [callback](datasets/README.md#dynamic-dispatch-regression-checks) and [loop](datasets/README.md#counted-loop-regression-checks) results.

For Python `match` statements, known list and tuple positions and dictionary keys are tracked separately. Starred captures and mapping remainders are shallow copies, so nested objects can still be shared. When a collection is unknown or a class supplies custom behavior, several captures may share the same evidence. The [independent project scores](datasets/README.md#first-results-from-the-sealed-projects) and [pattern rerun](datasets/README.md#pattern-capture-regression-checks) are recorded separately.

### Validation and exception paths

A local helper can narrow a scalar when its body limits accepted values to fixed choices. A Boolean result only applies to the value that was checked. A validator that raises on rejection narrows the successful path. If a handler catches the failure and keeps using the rejected value, Live Guard can still report that path. A helper's name or an escaping operation alone does not establish that a prompt is safe.

The analyzer follows explicit exception arguments, stored fields, causes and changes made to shared objects before a local call raises. It checks the first matching handler when it can resolve the exception type, including selected inherited types. Unknown exception classes and exception groups may reach several handlers. Implicit failures, external libraries, asynchronous scheduling and custom exception factories remain approximate. See the [guard](datasets/README.md#scalar-validation-regression-checks) and [exception](datasets/README.md#exception-propagation-regression-checks) regression results.

### Mutable object tracking

Live Guard follows references to ordinary instances, lists and dictionaries through assignments, selected local calls and returns. A write to one known field replaces its previous value. Possible writes to several targets retain earlier evidence. Nested aliases, shallow copies, standard deep copies, cycles, selected list and mapping operations, and later overwrites have regression tests. Dictionary defaults remain possible when a key is missing on one path. Ordinary dictionary unions use a fresh shallow copy. A required right-hand field replaces the left-hand one, while optional overrides keep both alternatives. Dictionary views follow subsequent writes. A value supplied by a user does not automatically mark an unrelated key. For standalone functions, standard mapping annotations supply unknown initial contents. Local calls use the actual arguments. Literal list slices, bounded repetitions and concatenations preserve positions and shallow aliases. Comprehensions can retain separate fields in each element. Runtime class metadata is tracked separately from scalar payloads. Ellipsis-only initializers retain possible writes. A fully known literal slot layout restricts those writes to instance storage. A missing allocator body requires a declared instance return or a concrete initializer before Live Guard assumes allocation. Standalone method checks can use simple default initialization. Unknown factories and external object models still require review. Slice assignment and deletion change the shared list. Dynamic keys and bounds can affect several fields. For computed field access, Live Guard tracks up to 32 alternative strings of up to 128 characters each. Simple string construction, runtime class names and case conversion can resolve a field. The engine follows writes, reads and deletion through reflection and live instance namespaces, including selected dictionary operations. Possible names branch from the same state. An unknown name keeps a wildcard path. A function stored on an instance retains its calling convention, while a plain function stored on the class binds to the instance. When several callbacks are possible, Live Guard can exclude ordinary Python signatures with incompatible arguments. Custom decorators and unpacked calls keep the alternatives open. The engine checks selected implicit calls for formatting, conversion, comparisons, iteration and dictionary access. Equality during a lookup is conditional. The engine can follow effects without assuming a comparison occurred. Method lookup precedes argument evaluation, and augmented assignments reuse the original target even when evaluating it has side effects. Local inheritance uses Python C3 order. A base expression can resolve to a single local class. Nested helpers can share mutable state and nonlocal bindings, including after the enclosing function returns. If only one branch defines a callback, a later read still considers changes on the other branch. Parent calls, property getters, setters and deleters, local indexing methods, stored bound methods and multiple runtime receivers are supported within the analysis limits. Unresolved external bases, custom descriptors, mutation by unknown libraries, custom copy hooks, arbitrary reflection and concurrent writes still need manual review.

To limit memory and work, analysis allows 256 tracked fields per object, 32 possible references per value and a nested traversal depth of 24. Reaching a limit marks analysis incomplete. See the [masked project evaluation](datasets/BLIND.md) for measured agreement and remaining misses.

## Command line and dashboard

From the repository root, scan one file or directory:

```sh
python -m llm_sast.main ./your_project --json --html --sarif --output-dir ./reports
```

The CLI returns 0 for a completed scan without critical or high findings, 1 when it finds critical or high risks, and 2 for an incomplete scan or invalid target. The optional dashboard accepts pasted or uploaded Python files. Use a project environment for the dashboard. On Windows, run `python -m venv .venv` once, then `.venv\Scripts\python.exe -m pip install -r requirements.txt` and `.venv\Scripts\python.exe run.py`. On macOS or Linux use `.venv/bin/python` for the last two commands. The existing browser editor integration remains available through `python live_guard.py`.

## Coverage and limits

When JSON reports have `scan_metadata.complete` set to false, the risk assessment is null. HTML and JSON can include local paths. Trace locations use file and line pairs. SARIF uses project-relative paths. Core findings omit source lines. [Operational guidance](SECURITY.md) covers report handling and CI exit codes.

Project budgets are 1 MiB per file, 32 MiB of UTF-8 source, 750,000 AST nodes and 5,000 files. Split larger reviews into related groups and check incomplete results. Live analysis uses 256 KiB per file, up to two worker processes, eight preview attempts and 500 displayed diagnostics. Python flow analysis follows loop back edges until its evidence stabilizes. It handles break, continue, early returns, selected implicit exceptions and cleanup paths. A limit of 8,192 graph nodes per scope or exhaustion of the per-file work budget produces an incomplete result. Exception types and pattern matches are approximations. Structural checks can still report unreachable syntax. Review dynamic dispatch, aliases, runtime validation and unsupported frameworks manually. See the [roadmap](ROADMAP.md) and [changelog](CHANGELOG.md).

## Research and verification

This repository implements the single-file Python framework described in [the project paper](IEEE.pdf), *Semantic Flow Analysis Framework for Mitigating Security Misconfigurations in Large Language Model API Integrations*. The paper's Flask case study is covered by a regression test, alongside equivalent OpenAI Responses, Anthropic and Gemini instruction arguments.

The checked-in five-file vulnerable fixture produced **39 findings** in this candidate, comprising **14 critical, 6 high, 17 medium and 2 low**. The paper reports **12 critical, 18 high and 11 medium**. Its reported F1 of 0.951 and 92% fix-resolution rate belong to the experiment in the paper. The original per-finding annotations, baseline tool configurations and fix adjudications are unavailable here for independent reproduction.

```sh
python -m pip install -r requirements.txt
python -B tools/validate.py
python -B datasets/check_sdk.py
python -B datasets/independent.py --check datasets/expected-v2.json
python -B datasets/blind.py baseline --check datasets/blind-current.json
python -B datasets/blind.py confirmation --check datasets/confirmation-current.json
python -B datasets/compare.py
python -m llm_sast.main sample_projects/vulnerable_app --json --html
python vscode/build.py
python vscode/verify.py
```

Local validation requires Node for JavaScript syntax checks. With a [local dataset cache](datasets/README.md#offline-verification), run `python -B tools/validate.py --cache-dir tmp` for the package, security, performance and cached benchmark checks. Add `--release-checks` to run both historical project comparisons as well. The optional SDK check downloads pinned public examples. See [evaluation details](datasets/README.md) for independent sample limitations. The paired evaluation measures the named rule in each labeled positive/negative pair. These small regression fixtures measure known behavior. The final command launches a disposable desktop VS Code profile and checks the packaged extension. On Linux, point `LIVE_GUARD_CODE` at the VS Code executable if needed and provide a display or use `xvfb-run -a`.

The [publishing guide](PUBLISHING.md) covers the first Marketplace listing and subsequent updates. Source and extension are distributed under the [MIT License](LICENSE).
