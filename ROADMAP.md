# Live Guard release gates

Run `python -B tools/validate.py` from the repository root with Python 3.11+, test dependencies and Node. Rebuild the VSIX after source changes. Every checkpoint requires passing Python tests, paired rule checks, JS syntax, a credential disclosure canary in all three report formats and a reproducible package. Also inspect diffs and CI. The [changelog](CHANGELOG.md) records local results. Release requires green hosted jobs on the candidate and review of residual risks.

## Scope and acceptance

1. **Audit** (baseline verified) — reconcile workspace with upstream, reproduce the two false alarms and record the baseline.
2. **Architecture** — use one rule execution path for editor and project. Remove repeated source reads, contain parser and rule failures, report partial scans.
3. **Detection** — distinguish fixed values, reassignments, branch merges and function boundaries. Show evidence for supported cross-module flows and preserve safe controls.
4. **Validation** — test paired cases, adversarial inputs, isolated multi-file projects and independently sourced examples. Separate drift tests from independent accuracy estimates.
5. **Optimization** — measure costs, bound resource use and verify unchanged diagnostics on the same inputs.
6. **Production** — harden local interfaces, add CI output, pin actions, test failure paths, document deployment.
7. **Release** — reconcile version, package, desktop verification and CI. Document follow-up checks. Publishing and merging are separate decisions.

## Audit at adce5fb

The editor calls each rule directly. The project detector independently deduplicates and handles errors. Rule construction reads entire files per alert. Input tracking uses a file-wide name set and keeps old definitions across overwrites. Formatting fixed text can raise a high alert. The flow engine resets at branches and has no project symbol table. The web and CLI paths accept large files, and web scans can look clean when parsing fails. The local VSIX matches its source. Three local-only files in basic_tests are outside the regression suite and release package.

## Decisions

Keep VS Code and the offline standard-library engine. Keep user code inert. Prioritize reproducible Python evidence and actionable paths before adding languages, weights trained on synthetic data, or runtime agents. New framework adapters need positive and negative controls. A calibrated classifier needs independent project-separated annotations and evidence of incremental benefit. No finite evaluation establishes universal detection.

## Phase 2 evidence

Phase 1 passed hosted CI. Phase 2 passed local parity, disk snapshot, encoding, oversize, rule failure and web error tests. Parse once per revision and report failure without a score. Per-file limits are 256 KiB live and 1 MiB on disk, plus 100,000 nodes and depth 160 after parsing. This is a work limit, not a process sandbox. Normalize touched source files to LF for reproducible packaging.

## Phase 3 evidence

Phase 2 passed hosted CI. Branch joins preserve possible input, literal membership and early returns narrow it. Previously 11 prompt-category matches included a fixed interpolation and a second warning on user content. Nine remain. The sensitive data and user input findings still fire. The secure sample remains at zero. Tests cover direct helper calls, aliases, relative imports, ambiguous names, exact operations and recursion. Resolve only included snapshots. Loop bodies are approximated once. Dynamic dispatch, mutable aliases and implicit flows remain out of scope. The depth and work budgets mark affected analyses incomplete.

## Phase 4 evidence

Phase 3 passed hosted CI. First development run matched both SDK checks in 2/5 files. After changes 5/5 development and 4/4 held-out files matched, 13 calls in all. [Method and upstream references](datasets/README.md). No examples were executed. These are third-party source samples with locally assigned structural labels. Independent adjudication of vulnerability precision and recall remains open.

## Phase 5 evidence

Phase 4 passed hosted CI. On tools/stress.py the 300-call median went from 37.04 to 16.54 ms. The 120-key workload went from 88.04 to 4.02 ms by offering eight previews instead of 120 and retaining all 120 diagnostics. The 500 pre-parsed trivial modules took 7.46 ms. Medians of three after one warm-up, local machine only. Folder and selection paths stop with an incomplete notice above 5,000 files, 750,000 AST nodes or 32 MiB of decoded UTF-8 text. Discovery still enumerates file names. The editor limits analysis to two workers and 500 visible findings, prioritizing severity.

## Phase 6 evidence

Phase 5 passed hosted CI. Portable SARIF location, multi-file trace, storage failure, web origin, host, file collision, size and privacy tests passed. The SDK samples passed again. [Operations](SECURITY.md) documents network dependencies, report sensitivity and limits of in-process parsing. Hosted dependency audit and desktop tests must pass before release.

## Phase 7 candidate verification

The [Phase 6 workflow](https://github.com/Rishikesh324/Live-Guard/actions/runs/50012283495) passed all four jobs. The 1.6.0 VSIX passed the Windows desktop test, version and package checks, 296 Python tests, SDK samples and local workload checks. The candidate hash is 061def15d19f12bf3c7d69a2d4c1a1f37e8078a3055f8f4000c20185d7e955e1 (SHA-256). Verify the exact branch commit in [GitHub Actions](https://github.com/Rishikesh324/Live-Guard/actions/workflows/verify.yml) before any release. See [publishing](PUBLISHING.md).

## Ongoing review

The workflow runs on pushes, pull requests and manual dispatch. The Monday schedule runs once merged to the default branch. Triage dependency alerts, failed integrations and benchmark changes. Reproduce each confirmed regression with a small inert test, add an independent negative control and compare with the same runtime and workload. Retain the previous VSIX for rollback. Keep each candidate under review until every required check passes.

Open research work includes independently adjudicated project-level accuracy, loops beyond one iteration, mutable aliases, confidence calibration and framework-specific adapters. Cross-language parsing, runtime enforcement and a trained ranking model each require a separate evaluation. This candidate supports local Python review. It cannot guarantee discovery of previously unseen problems.

## 2.0 milestone 1 - independent validation

[PR 1](https://github.com/Rishikesh324/Live-Guard/pull/1) merged at 635612e. Before engine changes, the [frozen report](datasets/baseline-1.6.json) recorded TP/FP/FN/TN of 21/9/0/16 on control lines and 9/6/12/3 on prompt files. Their F1 scores were 0.8235 and 0.5000. These are upstream label agreements on synthetic examples. The largest gaps involve exception paths, indirect content and differences in mitigation policy. The adapter lives outside the production package. Integrity, label alignment, coverage and incomplete-analysis failure tests passed. Local validation passed 302 tests, package and security checks and 9/9 public SDK examples. Median 500-module time was 7.93 ms. See [evaluation limits](datasets/README.md).

Next verify control-flow convergence, termination and cleanup semantics, then improve indirect origin tracking with independent negative controls. Require fresh blind project review before claiming generalization.

## 2.0 milestone 2 - control flow

[Milestone 1 CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50015800765) passed. The graph uses a forward worklist, joining one trace per origin kind until inputs stabilize. It keeps only pending and join states and reuses compiled scopes per file. Straight-line code bypasses the graph. Exit-specific cleanup preserves pending returns and exceptions. Typed handlers are conservative, implicit exceptions are selective, and the analysis does not prove exact iteration counts or model context-manager exception suppression. Exceeding the graph or work budget makes analysis incomplete.

[External results](datasets/control-v2.json) changed to 20/0/1/25 on control lines, F1 0.9756. The [one missed label](datasets/README.md#control-flow-comparison) follows an unhandled exception. Keeping unreachable code out of the data flow is deliberate. Prompt results stayed unchanged. Both the full gate and a repeat default pytest run passed 314 tests. Test discovery defaults to tests/ so local examples stay outside collection. A transient Windows loopback reset in the origin test cleared on repeat and merits follow-up. Windows VS Code, source privacy, package and nine SDK checks passed. Medians for 100 pre-parsed loops and 500 modules were 10.75 and 6.92 ms. These timings are local observations.

## 2.0 milestone 3 - indirect content and validation

[Milestone 2 CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50016574083) passed. Receiver models cover selected HTTP, database, retrieval, command-line, tool and chat APIs. The engine uses conservative unpacking for unknown rows, positional binding for literal pairs and isolated comprehension targets. A recognized passing verdict narrows only the missing-validation rule. Operations on aliases, framework-generated agent edges and mutable policies remain approximate. No integration imports a client SDK.

The [prompt comparison](datasets/expected-v2.json) rose from 9 to 19 of 21 positives with 6 of 9 negative files still flagged. F1 was 0.8261. Control agreement remained 45/46. These are now development measurements. Local validation passed 366 tests, package integrity and privacy checks and nine SDK examples. The 100-loop and 500-module medians were 13.86 and 6.99 ms. Next reduce control-flow overhead and check local loopback reliability.
