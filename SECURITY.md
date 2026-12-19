# Live Guard security and operations

Use desktop VS Code with a trusted interpreter or run the CLI from the Live Guard checkout. Analyze only code you are authorized to review. The scanner reads Python syntax without importing the submitted code. The CLI, editor and local Flask service are developer tools. Keep both browser services on loopback. Run untrusted bulk submissions inside a restricted disposable worker with memory, CPU, time and filesystem limits. [Python documents AST parser resource limits](https://docs.python.org/3/library/ast.html#ast.parse). The post-parse depth check cannot isolate interpreter crashes.

Install the dashboard in a dedicated environment from `requirements.txt`. The [Werkzeug Windows path advisory](https://github.com/advisories/GHSA-g6x2-hccm-hh4m) is addressed in 3.1.9. The scanner and VSIX do not use the dashboard server. Run `python -m pip check` in the selected environment and audit its resolved packages after upgrades.

The dashboard accepts local HTTP requests. Browser-origin and host checks do not authenticate local processes. File names are labels and the framework may spool uploads to a temporary file. Protect local storage. Do not expose the development server to a network. The dashboard uses local assets and sends no prompts to a model.

Keep reports private. HTML and JSON include local paths. SARIF uses paths relative to the scan root. Reports can contain variable names and rule descriptions. The assistant is opt-in and connects to a loopback service. A model server may forward data. Inspect its configuration and the excerpt before accepting a request.

## CI adoption

Run `python -m llm_sast.main ./src --sarif --output-dir ./reports` from the scanner checkout, with the target path set to your source tree. Consume `reports/llm_sast_report.sarif` locally or in a trusted CI job. The CLI writes a [SARIF 2.1.0 document](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support) and never uploads it. Preserve the scanner exit code across artifact collection. Treat code 2 as incomplete, 1 as high or critical matches, and 0 as complete without such matches. A score is heuristic. Review new alerts with the responsible developer.

Verification jobs use read-only repository permissions and [commit-pinned actions](https://docs.github.com/en/actions/reference/security/secure-use). The independent job needs network access to pinned public examples, PyPI and advisory data. Only the version-tag release job has permission to publish assets. It runs after verification, checks the tag against the package and confirms the commit is on the main branch. A service outage is an unresolved check. Inspect failed jobs before retrying.

## Reporting issues

Contact the maintainer privately through GitHub security advisories if enabled. Provide the affected version, supported platform, minimal synthetic example and observed behavior. Never include working keys, proprietary source or identifiable records. Rotate any exposed credential independently of editing the source.
