# Live Guard for Python

Review Python LLM integrations directly in VS Code. Live Guard analyzes OpenAI, Anthropic and Gemini calls, follows external input into prompts, and reports risks using the OWASP Top 10 for LLM Applications 2026. It runs offline with Python 3.11 or later and desktop VS Code 1.85 or later.

**The 2.0.0 candidate** follows loop-carried values and distinguishes returns, breaks, exceptions and cleanup paths. A trace can revisit an earlier line in the next iteration. Selected network, database, upload and retrieval APIs are tracked. When a list, dictionary or ordinary Python instance has several names, Live Guard can follow writes through aliases and parameter passing. Live Guard follows nested helpers and captured variables, single resolved base factories, local Python inheritance, parent calls, property reads and writes, bound methods and alternative receivers. It checks custom allocation and parent initialization. An initializer declared with an ellipsis can preserve evidence from its arguments and defaults. A closed literal slot layout limits possible writes. Unknown allocator results still need review. Selected list slices, dictionary unions, updates and local indexing methods preserve mutation history. Keys and values are tracked separately, including through live views and item unpacking. Live Guard can resolve simple computed names in getattr, setattr and delattr. It follows mutations through vars and the instance dictionary and tracks callbacks assigned to classes and instances. For multiple callbacks, known argument counts and names can exclude incompatible choices. Selected text conversions, iteration, membership tests and key comparisons can invoke local methods implicitly. Unknown keys and custom object hooks still need manual review. The loop cost check looks for a path back to the same unconditional loop header after a request. Review incomplete scans whenever a work limit is reached. Open **Why this matters** or a report to compare the 2025 label used in earlier releases. For example, Improper Output Handling moved from LLM05 to LLM10. Each finding counts once. [OWASP 2026 categories](https://genai.owasp.org/top-10-for-llm-applications-2026/)

## Review a file

Open a local Python file or create an unsaved document in Python language mode. Click the shield in the Activity Bar. Each finding links to a source line. Expand a traced request to follow the input through assignments or message construction. Read **Why this matters** for the rule, category and suggested change. Findings also appear in **View → Problems**.

Where available, **Preview fix** compares the original text with a proposed change. Apply the preview using the check mark, or use Quick Fix on the original line. Undo works normally. Selected literal credentials, token limits and simple parameterized SQLite comparisons have built-in edits. Set the indicated environment variable when moving a key out of source.

## Scan selected files

Click the Live Guard shield and choose **Scan files and view report…**. Select one or more saved local Python files. A report opens in VS Code with the selected file paths, severity summary, findings, and suggested fixes. This works without opening a workspace folder. To keep a copy, click the save icon in the report tab or run **Live Guard: Save Report As…** while viewing it. Choose HTML or JSON. The scan reads the saved versions on disk.

## Export a project report

Save the files you want to include. Open the Command Palette and run **Live Guard: Export Project Security Report**. Choose the workspace folder if prompted, select HTML, JSON or SARIF and choose a filename. Reports include the nine core security rules and identify incomplete analysis. HTML and JSON include local paths. SARIF uses project-relative locations. Incomplete scans withhold the score. Review them before sharing.

## Ask a local model

Deterministic findings and built-in fixes work independently of the model. To get additional guidance, start a local Ollama server with a locally installed model or load a model in LM Studio and start its local server on port 1234. Select the provider in **Live Guard: Assistant**. Enter the installed model ID under **Live Guard: Model**. Ollama defaults to `qwen3.5:4b`. LM Studio can use its first loaded model.

**Ask local model** sends the finding's rule evidence and recommendation to the loopback server. **Explain with source lines…** shows the exact excerpt and asks before sending it. Excerpts can include credentials. Use local model weights and disable cloud routing in your model server. Suggestions open as read-only text.

## Analysis scope

Live checks accept local or unsaved Python documents up to 256 KiB and pause while syntax is incomplete. Project scans read saved Python files, skip common dependency and build directories, and trace direct calls to local functions across included Python files. The editor uses one file at a time. Complex control flow, dynamic imports and runtime behavior require manual review. Per-project limits are 5,000 files, 32 MiB of UTF-8 text and 750,000 AST nodes. Per-file project scans accept 1 MiB. Live checks show at most 500 findings and offer up to eight previews at a time. Supplemental SQL and agent diagnostics appear in the current-file review. The extension has no telemetry or source-history store.

If Python cannot be found, set **Live Guard: Python** to the full interpreter path in User Settings and run **Live Guard: Check Current File**. For source, issue reports and release instructions, visit the [Live Guard repository](https://github.com/Rishikesh324/Live-Guard).
