# Live Guard development history

This archive records earlier engineering checkpoints. See the [release notes](../CHANGELOG.md) for shipped changes and the [release policy](../datasets/BLIND.md#current-release-policy) for current requirements.

Run `python -B tools/validate.py` from the repository root with Python 3.11+, test dependencies and Node. Rebuild the VSIX after source changes. Every checkpoint requires passing Python tests, paired rule checks, JS syntax, a credential disclosure canary in all three report formats and a reproducible package. Also inspect diffs and CI. The [changelog](benchmarks.md) records local results. Release requires green hosted jobs on the candidate and review of residual risks.

## Candidate status

The [2.0 milestones](#20-milestone-1---independent-validation) follow the historical 1.6 record. Use the [current evaluation](../datasets/README.md#indirect-content-comparison) and [results](../datasets/expected-v2.json) when checking this candidate.

The [paired holdout](../datasets/README.md#first-control-flow-holdout-results) and [release policy](../datasets/BLIND.md#current-release-policy) cover the latest candidate. All seven phases have passed their local checks. Pysa is scored at attributed positions with mandatory retention of direct hits, issue matches, caller paths and endpoint evidence. The historical sink-only comparison remains available for audit. Hosted CI awaits the GitHub update. No version has been published by this verification run.

## Scope and acceptance

1. **Audit** (baseline verified) — reconcile workspace with upstream, reproduce the two false alarms and record the baseline.
2. **Architecture** — use one rule execution path for editor and project. Remove repeated source reads, contain parser and rule failures, report partial scans.
3. **Detection** — distinguish fixed values, reassignments, branch merges and function boundaries. Show evidence for supported cross-module flows and preserve safe controls.
4. **Validation** — test paired cases, adversarial inputs, isolated multi-file projects and independently sourced examples. Separate drift tests from independent accuracy estimates.
5. **Optimization** — measure costs, bound resource use and verify unchanged diagnostics on the same inputs.
6. **Production** — harden local interfaces, add CI output, pin actions, test failure paths, document deployment.
7. **Release** — reconcile version, package, desktop verification and CI. Document follow-up checks. Publishing and merging are separate decisions.

## Audit at adce5fb

The editor calls each rule directly. The project detector independently deduplicates and handles errors. Rule construction reads entire files per alert. Input tracking uses a file-wide name set and keeps old definitions across overwrites. Formatting fixed text can raise a high alert. The flow engine resets at branches and has no project symbol table. The web and CLI paths accept large files, and web scans can look clean when parsing fails. The local VSIX matches its source.

## Decisions

Keep VS Code and the offline standard-library engine. Keep user code inert. Prioritize reproducible Python evidence and actionable paths before adding languages, weights trained on synthetic data, or runtime agents. New framework adapters need positive and negative controls. A calibrated classifier needs independent project-separated annotations and evidence of incremental benefit. No finite evaluation establishes universal detection.

## Phase 2 evidence

Phase 1 passed hosted CI. Phase 2 passed local parity, disk snapshot, encoding, oversize, rule failure and web error tests. Parse once per revision and report failure without a score. Per-file limits are 256 KiB live and 1 MiB on disk, plus 100,000 nodes and depth 160 after parsing. This is a work limit, not a process sandbox. Normalize touched source files to LF for reproducible packaging.

## Phase 3 evidence

Phase 2 passed hosted CI. Branch joins preserve possible input, literal membership and early returns narrow it. Previously 11 prompt-category matches included a fixed interpolation and a second warning on user content. Nine remain. The sensitive data and user input findings still fire. The secure sample remains at zero. Tests cover direct helper calls, aliases, relative imports, ambiguous names, exact operations and recursion. Resolve only included snapshots. Loop bodies are approximated once. Dynamic dispatch, mutable aliases and implicit flows remain out of scope. The depth and work budgets mark affected analyses incomplete.

## Phase 4 evidence

Phase 3 passed hosted CI. First development run matched both SDK checks in 2/5 files. After changes 5/5 development and 4/4 held-out files matched, 13 calls in all. [Method and upstream references](../datasets/README.md). No examples were executed. These are third-party source samples with locally assigned structural labels. Independent adjudication of vulnerability precision and recall remains open.

## Phase 5 evidence

Phase 4 passed hosted CI. On tools/stress.py the 300-call median went from 37.04 to 16.54 ms. The 120-key workload went from 88.04 to 4.02 ms by offering eight previews instead of 120 and retaining all 120 diagnostics. The 500 pre-parsed trivial modules took 7.46 ms. Medians of three after one warm-up, local machine only. Folder and selection paths stop with an incomplete notice above 5,000 files, 750,000 AST nodes or 32 MiB of decoded UTF-8 text. Discovery still enumerates file names. The editor limits analysis to two workers and 500 visible findings, prioritizing severity.

## Phase 6 evidence

Phase 5 passed hosted CI. Portable SARIF location, multi-file trace, storage failure, web origin, host, file collision, size and privacy tests passed. The SDK samples passed again. [Operations](../SECURITY.md) documents network dependencies, report sensitivity and limits of in-process parsing. Hosted dependency audit and desktop tests must pass before release.

## Phase 7 candidate verification

The [Phase 6 workflow](https://github.com/Rishikesh324/Live-Guard/actions/runs/50012283495) passed all four jobs. The 1.6.0 VSIX passed the Windows desktop test, version and package checks, 296 Python tests, SDK samples and local workload checks. The candidate hash is 061def15d19f12bf3c7d69a2d4c1a1f37e8078a3055f8f4000c20185d7e955e1 (SHA-256). Verify the exact branch commit in [GitHub Actions](https://github.com/Rishikesh324/Live-Guard/actions/workflows/verify.yml) before any release. See [publishing](../PUBLISHING.md).

## Ongoing review

The workflow runs on pushes, pull requests and manual dispatch. The Monday schedule runs once merged to the default branch. Triage dependency alerts, failed integrations and benchmark changes. Reproduce each confirmed regression with a small inert test, add an independent negative control and compare with the same runtime and workload. Retain the previous VSIX for rollback. Keep each candidate under review until every required check passes.

Open research work includes independently adjudicated project-level accuracy, loops beyond one iteration, mutable aliases, confidence calibration and framework-specific adapters. Cross-language parsing, runtime enforcement and a trained ranking model each require a separate evaluation. This candidate supports local Python review. It cannot guarantee discovery of previously unseen problems.

## 2.0 milestone 1 - independent validation

[PR 1](https://github.com/Rishikesh324/Live-Guard/pull/1) merged at 635612e. Before engine changes, the [frozen report](../datasets/baseline-1.6.json) recorded TP/FP/FN/TN of 21/9/0/16 on control lines and 9/6/12/3 on prompt files. Their F1 scores were 0.8235 and 0.5000. These are upstream label agreements on synthetic examples. The largest gaps involve exception paths, indirect content and differences in mitigation policy. The adapter lives outside the production package. Integrity, label alignment, coverage and incomplete-analysis failure tests passed. Local validation passed 302 tests, package and security checks and 9/9 public SDK examples. Median 500-module time was 7.93 ms. See [evaluation limits](../datasets/README.md).

Next verify control-flow convergence, termination and cleanup semantics, then improve indirect origin tracking with independent negative controls. Require fresh blind project review before claiming generalization.

## 2.0 milestone 2 - control flow

[Milestone 1 CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50015800765) passed. The graph uses a forward worklist, joining one trace per origin kind until inputs stabilize. It keeps only pending and join states and reuses compiled scopes per file. Straight-line code bypasses the graph. Exit-specific cleanup preserves pending returns and exceptions. Typed handlers are conservative, implicit exceptions are selective, and the analysis does not prove exact iteration counts or model context-manager exception suppression. Exceeding the graph or work budget makes analysis incomplete.

[External results](../datasets/control-v2.json) changed to 20/0/1/25 on control lines, F1 0.9756. The [one missed label](../datasets/README.md#control-flow-comparison) follows an unhandled exception. Keeping unreachable code out of the data flow is deliberate. Prompt results stayed unchanged. Both the full gate and a repeat default pytest run passed 314 tests. Test discovery defaults to tests/ so local examples stay outside collection. A transient Windows loopback reset in the origin test cleared on repeat and merits follow-up. Windows VS Code, source privacy, package and nine SDK checks passed. Medians for 100 pre-parsed loops and 500 modules were 10.75 and 6.92 ms. These timings are local observations.

## 2.0 milestone 3 - indirect content and validation

[Milestone 2 CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50016574083) passed. Receiver models cover selected HTTP, database, retrieval, command-line, tool and chat APIs. The engine uses conservative unpacking for unknown rows, positional binding for literal pairs and isolated comprehension targets. A recognized passing verdict narrows only the missing-validation rule. Operations on aliases, framework-generated agent edges and mutable policies remain approximate. No integration imports a client SDK.

The [prompt comparison](../datasets/expected-v2.json) rose from 9 to 19 of 21 positives with 6 of 9 negative files still flagged. F1 was 0.8261. Control agreement remained 45/46. These are now development measurements. Local validation passed 366 tests, package integrity and privacy checks and nine SDK examples. The 100-loop and 500-module medians were 13.86 and 6.99 ms. Next reduce control-flow overhead and check local loopback reliability.

## 2.0 milestone 4 - reliability and candidate checks

[Milestone 3 CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50017658132) passed. The cost rule intersects forward and reverse reachability within each unconditional loop so a request followed by a guaranteed exit does not trigger a repeated-cost warning. Missing output limits remain an independent check. Loop analysis does not infer spending limits from dynamic guards or prove an infinite run. The solver prioritizes loop feedback, indexes imports once and bounds even folded graph construction. The optional browser server rejects ambiguous framing and incomplete bodies, limits socket waits and sends rejection responses before a bounded drain. Repeated origin checks returned the expected errors.

380 tests passed locally, including separate failure controls. Windows desktop VS Code verified the new loop-carried retrieval trace, its removal after a break, fixes and live updates. All nine SDK examples, per-case checks on 76 external labels, JS syntax, report privacy and package reproducibility passed. Local medians were 14.27 ms for dense requests, 4.26 ms for 120 diagnostics, 13.42 ms for 100 loops and 6.72 ms for 500 pre-parsed modules. Compare only like workloads. No cross-platform speed claim follows.

Candidate VSIX SHA-256 is `ce6507e478de9bf7708884d2c070a0258f3f5a0f586e9017e3b90aa84787f0de`. Check both branch and pull-request jobs before promotion. Keep 1.6.0 on main until review. Open work includes blind project-level annotation, implicit agent handoffs, mutable aliases, mitigation review and model-specific calibration. The current external suites are regression checks after development.

## 2.0 milestone 5 - blind baseline

[Previous PR checks](https://github.com/Rishikesh324/Live-Guard/actions/runs/50018608249) passed. The engine at 6952a97 was frozen before the [masked benchmark](../datasets/BLIND.md). Observed CodeQL agreement was 205/225 and Pysa agreement was 118/188. Fifteen additional Pysa issue positions were outside scope. No individual case failures were used for implementation. Five further groups remain reserved. These results are synthetic propagation measurements with different label conventions. Local quality, security, packaging, 386 tests, nine SDK samples and the earlier 76 labels passed. The 100-loop and 500-module medians were 12.19 and 6.55 ms.

## 2.0 milestone 6 - object state

[Baseline CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50107675334) passed. Allocation sites and bounded call contexts distinguish object identities. Each path has immutable snapshots, with strong writes for unique targets and conservative joins for aliases, loops and dynamic keys. Branches, local methods, copies, cycles and object limits have explicit tests. The [comparison](../datasets/BLIND.md#object-state-comparison) corrected 36 disagreements and introduced six, with no change to prior SDK or prompt regression gates. The project scores were stable across three additional hash seeds. Earlier language restricting inspection of individual cases applied to the initial measurement. New mismatches were reviewed after that freeze. The five confirmation groups remain unopened.

The 445 local tests, Windows desktop alias trace and clear-on-overwrite check, privacy canaries and reproducible package passed. Median time for a pre-parsed 100-field alias workload was 1.29 ms. Other medians were 14.20 ms for 100 loops and 6.75 ms for 500 modules. More precise state carries overhead. The frozen candidate SHA-256 is `c63f61debe0fa27b53c7d3999d1b2c60b76a038d1c70384ef589119064011d75`.

## 2.0 milestone 7 - confirmation and release review

[Object-state CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50109755743) passed. The [frozen first comparison](../datasets/BLIND.md#first-confirmation-on-the-reserved-groups) produced mixed results. CodeQL improved by one correct negative. Pysa had two fewer false positives and three more false negatives. No incident-level tuning used the reserved groups. Keep the PR in draft while this regression is unresolved. The package is unchanged from milestone 6.

Reproduction passed for both groups and all earlier sample checks. All 447 local tests, privacy, packaging and syntax checks passed. Medians were 14.65 ms for 100 loops, 1.26 ms for 100 aliased fields and 6.86 ms for 500 modules. The separate paired release check exited 1 as intended.

## 2.0 milestone 8 - object boundary follow-up

[First confirmation CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50110284160) passed reproducibility checks. Locally authored tests exposed missing state across class attribute fallback, record positions and argument binding. The follow-up supports direct static and class methods, shared defaults, selected record factories and variadic arguments. Complex multiple inheritance, runtime descriptors and third-party mutations remain unmodeled. The [follow-up comparison](../datasets/BLIND.md#follow-up-engine) preserved the initial confirmation report. The repeated Pysa check recovered one miss, while false alarms rose by two relative to the first confirmation. Against the original 6952a97 engine, two additional misses remain and the total number of false alarms is unchanged. Treat this as an unresolved release regression. Tag workflows enforce the paired comparison. Review mismatches independently and use a new blind split before claiming generalization.

461 tests, the Windows VS Code extension, prior sample suites, privacy checks, syntax and packaging passed. Medians were 14.55 ms for 100 loops, 1.40 ms for 100 aliased fields and 7.81 ms for 500 pre-parsed modules. VSIX SHA-256 is `24bf1bae9c9a5008b2487a669ee47666f88d4f4634fd0a1bc7793f34f45f25cd`. The explicit release check exits 1.

## 2.0 milestone 9 - constructor recall

The [constructor review](../datasets/BLIND.md#constructor-regression-review) records 13/18 Pysa positives recovered and 12 direct-probe false positives. Relative to c672289 the miss count fell from seven to five. An extra direct finding at a different location from the upstream caller keeps the release check red. The original references, manifest and scoring thresholds are unchanged. Six additional Pysa groups are reserved by content hash. There were 481 passing tests plus SDK, prior label, privacy and package checks. Median times for 100 loops, 100 aliased fields and 500 pre-parsed modules were 17.77, 1.65 and 9.71 ms. Next exercise full method resolution and mutable state across receiver alternatives.

## 2.0 milestone 10 - inheritance and dynamic dispatch

[Constructor CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50114402811) passed. The engine resolves local classes in C3 order, evaluates local dependencies before importers and binds virtual, class, static, property and callable members. Each candidate receives a separate incoming state and updates are merged after dispatch. Unknown bases, arbitrary metaclasses and external descriptors remain approximate. Inconsistent local hierarchies and exceeded depth, target or work limits mark analysis incomplete. Direct and inherited callbacks, alternative receiver writes, diamond order and shadows have tests.

The 495 local tests, security and packaging checks, all nine SDK examples, prior prompt/control results and both project fingerprints passed. The one excess direct-probe disagreement still blocks release. Local medians were 11.45 ms for 100 calls with two receiver classes, 23.57 ms for 100 loops, 1.74 ms for 100 aliased fields and 9.75 ms for 500 pre-parsed modules. These measurements include the additional dispatch work.

## 2.0 milestone 11 - mutation and alias precision

[Dispatch CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50115817306) passed. Property setters and deleters, locally resolved indexing methods, list shifts, slice operations and starred unpacking now respect shared receiver identity and shallow copies. Mapping updates track conditional presence and wildcard order. Unknown slice bounds, mixed custom indexing implementations and arbitrary descriptors remain conservative or unsupported. Read the [paired results](../datasets/BLIND.md#mutation-review) for two newly missed probes after an invalid unpack and the existing Pysa release hold.

All 537 tests, the prior prompt and control labels, nine SDK samples, syntax checks, report privacy and package checks passed. Windows desktop VS Code followed a property setter through a stored method and parent call, then cleared the warning on overwrite. Median times were 19.78 ms for 100 loops, 1.84 ms for 100 aliased fields, 11.87 ms for 100 polymorphic calls and 9.81 ms for 500 pre-parsed modules. Freeze VSIX SHA-256 `78444f9d097724f32ad282f96a292caafcc7628737aa13631c5a20b2834a186a` for the six reserved Pysa groups.

## 2.0 milestone 12 - first transfer measurement

[Mutation CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50118203103) passed. The [six reserved Pysa modules](../datasets/BLIND.md#reserved-pysa-modules) contributed 32 scored arguments. Against c672289 the candidate recovered one positive and added four false positives according to the direct-position protocol. All four new disagreements have an upstream issue at an exact source position on the trace. A separate diagnostic records this evidence without modifying scores. One module had no probes, and 26 issue positions were outside the direct observations. These modules are now regression data.

The 545 local tests, privacy checks, package verification, syntax checks, nine SDK cases, prior sample results and three project fingerprints passed. Median times were 18.23 ms for 100 loops, 1.86 ms for 100 aliased fields, 11.31 ms for 100 polymorphic calls and 9.68 ms for 500 pre-parsed modules. The package hash remains identical to milestone 11. The strict tag comparison exits 1 on the confirmation and transfer false-positive counts. Keep the draft open. Obtain independently reviewed source-to-observation paths for a fresh set of modules before making broader claims.

## 2.0 milestone 13 - evaluation order and generated mutation checks

[Transfer comparison CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50118995273) passed. Six new checks failed before the fix. Method selection now precedes argument side effects. Rebinding a name leaves the previously selected receiver intact while mutations of the referenced object remain visible. A field masking one inherited method no longer hides another candidate's implementation. Augmented assignment reads and writes a single captured location. Dynamic indices, external descriptors and arbitrary operator overloads remain approximate.

The 555 local tests include 300 generated sequences of 25 list operations checked against ordinary Python lists of Boolean markers. The local run covered 2,584 resulting element positions. No generated source is executed. Windows desktop VS Code, privacy checks, syntax, package verification, nine SDK samples, the 76 earlier labels and three frozen project comparisons passed. No prediction fingerprint changed. Higher direct-probe FP counts still block release. Median times were 16.55 ms for 100 loops, 1.53 ms for 100 aliased fields, 9.55 ms for 100 polymorphic calls and 8.07 ms for 500 pre-parsed modules. VSIX SHA-256 is `b74c877f6c8eee8e395af3e1326259278a770bf8b3a6a1ffc71f35d1d5410680`.

## 2.0 milestone 14 - independent disagreement review

[Prior CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50229368222) passed. The [review](../datasets/BLIND.md#independent-review-of-the-8fa2008-disagreements) found 11 upstream paths to reported sinks and nine cases consistent with copied or shared Python state. The remaining observations include precision defects, unreachable operations and unknown model behavior. No evidence was used to remove labels or suppress alerts. Review coverage is now checked in CI.

The unchanged package, all 567 local tests, report privacy checks, 76 earlier labels, nine SDK samples and three frozen project reports passed. Medians were 14.77 ms for 100 loops, 1.47 ms for 100 aliased fields, 9.20 ms for 100 polymorphic calls and 7.93 ms for 500 pre-parsed modules. The strict comparison remains blocked on two Pysa groups.

## 2.0 milestone 15 - sequence and type precision

[Review CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50299501009) passed. Thirteen new tests failed on the previous engine. Bounded list arithmetic now retains positions and shallow aliases. Large or unknown repeat counts use an element summary. Comprehensions track field shapes and merge potential side effects. Runtime type metadata can resolve local shared fields. Arbitrary metaclasses and custom operators remain approximate.

All 584 tests, syntax checks, package and privacy validation, Windows desktop verification, nine SDK cases and 76 earlier labels passed. The [new guard](../datasets/BLIND.md#precision-regression-checks) found three fewer Pysa false positives and no new errors. The original release comparison remains blocked. Medians were 15.30 ms for 100 loops, 1.55 ms for 100 aliased fields, 9.45 ms for 100 polymorphic calls and 8.23 ms for 500 pre-parsed modules.

## 2.0 milestone 16 - mapping precision and endpoint verification

[Sequence CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50300031572) passed. Key, value and item projections, list materialization, annotation contracts and writes through aliases have paired tests. The 620 local tests include 150 deterministic dictionary traces checked against independent Python marker data. Windows desktop, package, syntax and privacy checks, all SDK cases and the 76 earlier labels passed. The [comparison](../datasets/BLIND.md#mapping-precision) shows 68 detected Pysa positives and 23 false positives across the three groups, up from 61 positives and down from 31 false positives. Every previously detected positive remained detected. The project data is now regression data.

One new negative has a matching upstream issue at both endpoints. The strict individual check and the original aggregate check still fail and both block release tags. Routine CI checks each original positive, both error counts per group and requires matching endpoints for any new Pysa negative. Unresolved observations include opaque constructors, dynamic deletion and unsupported custom behavior. Next obtain independent path labels beyond these upstream projects before any release decision.

Median times were 15.16 ms for 100 loops, 1.54 ms for 100 aliased fields, 9.74 ms for 100 polymorphic calls and 8.09 ms for 500 pre-parsed modules. VSIX SHA-256 is `c0b7d22981d6f953b4ad07560e3bd80f9d4148406e2f9bd850766fe205695763`.

## 2.0 milestone 17 - independent labels

[Previous CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50301268560) passed. The [independent evaluation](../datasets/README.md#external-call-and-literal-flow-labels) scored 45/64 named local edges with no extras and matched 7/9 positive Joern flows and 2/2 negative controls. The engine and VSIX remain unchanged. All 625 local tests, privacy, packaging, syntax, SDK checks, 76 prior labels and 563 prior project observations passed their routine checks. The earlier release holds remain. Medians were 15.53 ms for 100 loops, 1.58 ms for 100 aliased fields, 9.55 ms for 100 polymorphic calls and 8.45 ms for 500 pre-parsed modules.

## 2.0 milestone 18 - opaque constructors

[Dataset CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50309165905) passed. Ellipsis-only initializers can write any valid slot, including inherited storage. Open layouts keep a wildcard. Argument positions and names alone cannot identify a field. An unimplemented allocator needs an instance return hint or concrete initialization. Treating every stub as an instance introduced an extra Pysa alert in development. Methods without call sites now get isolated previews using simple default initialization where available. Required arguments, allocator stubs without evidence and arbitrary initialization callbacks remain uncertain.

Local checks passed with 650 tests, privacy and package checks, Windows desktop diagnostics, fixes and refresh, all SDK cases and the 76 previous labels. All 563 earlier project observations were unchanged. Development PyCG coverage rose from 45 to 47 of 64 local edges with no extra edges. Joern rose from 7 to 9 of 9 positive flows, with both separate negative controls still clear. These are synthetic checks. The release holds remain.

Medians were 15.23 ms for 100 loops, 1.52 ms for 100 aliased fields, 9.58 ms for 100 polymorphic calls and 8.28 ms for 500 pre-parsed modules. VSIX SHA-256 is `a76aac7ba0a770449b43d3c9d1950ff137ccc6c568c8b083bc148e7f90a2c82d`.

## 2.0 milestone 19 - computed object mutations

[Constructor CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50310334215) passed. The value domain now distinguishes a complete set of short strings from a partial set with an unknown path. Each possible key receives the original heap before joining effects. Simple interpolation, constant slices, case conversion and class names can refine keys. Live instance namespaces bypass properties and indexing hooks. Plain class functions bind to instances and previously bound callbacks keep their receivers. These models have limits. Arbitrary descriptors, repeated choices correlated across statements, external code and dynamic names beyond the tracked set remain uncertain.

On 320 generated field observations all 135 positives remained detected, and extra alerts fell from 185 to zero. Development results reached 64/64 named PyCG edges with no extras and 9/9 Joern positives with both negative controls clear. See [methods and scope](../datasets/README.md#computed-field-checks). The 563 earlier project observations were unchanged, including under three additional hash seeds. The historical release blocks remain.

All 689 tests, security and package checks, Windows desktop diagnostics, fixes and refresh, SDK samples and 76 prior labels passed routine validation. Medians were 17.71 ms for 100 loops, 1.64 ms for 100 aliased fields, 11.53 ms for 100 polymorphic calls and 9.87 ms for 500 pre-parsed modules. The expanded domain cost additional time on these workloads. Literal reuse is bounded within a module. VSIX SHA-256 is `805e0af2889cc62aa21a907a68239b02bb34e30eeff658b3ee5834ea091a247c`. Freeze this engine before measuring the reserved group.

## 2.0 milestone 20 - reserved evaluation checkpoint

[Mutation CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50311608932) passed. Both prediction seals matched the [18-program evaluation](../datasets/README.md#reserved-evaluation). The frozen engine retained 17 matches, added 12 correct edges and one incorrect edge. The baseline comparison failed as expected on a replaced callback. Precision acceptance remains open pending a general correction and a separate rerun. Additional list and operator cases are reserved. Earlier release holds also remain.

All 692 local tests, packaging, security, SDK and prior label checks passed. The engine and installed package contents did not change. Workload medians were 24.85 ms for 100 loops, 2.23 ms for 100 aliased fields, 17.26 ms for 100 polymorphic calls and 14.70 ms for 500 pre-parsed modules. The unchanged engine timed slower on this run. Individual timings are environment sensitive.

## 2.0 milestone 21 - dictionary unions

[Checkpoint CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50312454080) passed. Reuse the mapping overlay after evaluating both operands, keeping an independent outer map and shared nested values. The [post-review check](../datasets/README.md#dictionary-union-correction) removed the extra edge while preserving all 29 correct edges. All three reserved references pass. The six remaining misses and both historical Pysa release blockers remain. Overloaded operators are outside this model.

All 704 tests passed including 80 generated update chains. Windows desktop verification, security, packaging, SDK checks, 76 prior labels and 563 project observations passed. Workload medians were 20.66 ms for 100 loops, 1.99 ms for 100 aliased fields, 13.36 ms for 100 polymorphic calls and 11.61 ms for 500 pre-parsed modules. VSIX SHA-256 is `1d14a95e9c32246e96440fa6cca4a64711610e88b9988f492bb75836af4a4ab1`.

## 2.0 milestone 22 - callback compatibility

[Union CI](https://github.com/Rishikesh324/Live-Guard/actions/runs/50312840603) passed. An [incomplete analysis](../datasets/README.md#additional-pre-label-check) during prediction led to a narrower change for possible call targets. The engine checks bound receivers, positional and keyword-only parameters, variadic arguments and defaults. Decorators and unpacking retain possible targets. The 16 additional predictions completed before graph label retrieval. One source was inspected for diagnosis. Keep it separate from the remaining 15.

All 724 tests passed, including true recursion and incompatible alternatives. Security and package checks, Windows desktop verification, SDK samples, prior 76 labels, all 563 project observations and the two earlier external graph groups passed. The original release holds remain. Medians were 27.31 ms for 100 loops, 2.71 ms for 100 aliased fields, 15.64 ms for 100 polymorphic calls and 10.93 ms for 500 pre-parsed modules. VSIX SHA-256 is `0bb48dca2ec912e09a168bb4d0afc70a8413f6809fb4273850d97b321d2829c2`.

## 2.0 milestone 23 - additional call graphs

[Results and timing](../datasets/README.md#additional-results) for the frozen candidate b5ee625 show 16/26 matches on 15 uninspected cases, up from 6/26. The inspected program improved from 1/2 to 2/2. Neither engine added extra edges. Both prediction hashes matched. The ten misses were in the operator group. Treat these cases as regression data going forward.

The 725 tests, privacy and package checks, 9 SDK samples, 76 earlier labels, 563 project observations and three external graph groups passed routine local checks. Historical Pysa release checks still block release. Medians were 18.86 ms for 100 loops, 1.81 ms for 100 aliased fields, 12.04 ms for 100 polymorphic calls and 9.85 ms for 500 pre-parsed modules.

## 2.0 milestone 24 - Python protocol calls

The analyzer now follows selected type-level operations without using instance-level shadows. It separates the conversion result from stored data, preserves optional comparison effects and follows iterators through unpacking, list expansion and comprehensions. Generator values are merged. Exact suspension order, native hooks and precise hash collisions remain outside the model.

[Reviewed graph results](../datasets/README.md#implicit-method-regression-checks) improved to 31/35 and 28/28 with zero extra edges. The four remaining misses involve nested functions and bases chosen by function calls. All 766 tests, privacy and packaging, Windows desktop verification and the previous datasets passed routine checks. Both Pysa release holds remain. Medians were 17.22 ms for 100 loops, 1.76 ms for 100 aliased fields, 11.32 ms for 100 polymorphic calls and 9.53 ms for 500 pre-parsed modules. VSIX SHA-256 is `6d7616f86443e581a8bd3f46f88994c5dc2cc37cd2bc24b39ce4876f90460181`.

## 2.0 milestone 25 - lexical scope and class bases

Local helpers now carry references to their enclosing bindings. Sibling closures can observe nonlocal writes and later changes to captured objects. Defaults keep their original values. A helper using zero-argument parent delegation uses its own first argument and the surrounding method's defining class. A base expression resolving to one class participates in local C3 lookup. Ambiguous bases, custom metaclasses, dynamic decorators and detailed generator state remain limitations.

The [scope rerun](../datasets/README.md#scope-and-base-resolution-rerun) matched all 35 reserved edges. Across all three reviewed PyCG groups the engine matched 127 expected local edges with no extra edges. The callbacks also corrected one CodeQL false positive on a locally shadowed constructor. The other 562 observations stayed unchanged across three extra hash seeds. The original Pysa holds still block release. The 786 tests, package and privacy checks, Windows desktop verification, SDK cases and prior labels passed routine validation.

Medians were 17.31 ms for 100 loops, 1.66 ms for 100 aliased fields, 11.47 ms for 100 polymorphic calls and 9.54 ms for 500 pre-parsed modules. VSIX SHA-256 is `f142da2b0ef62bd3184fceb5e27f4b82869b3329299ded6f947e049a717d0ee3`.

## 2.0 milestone 26 - closure branch isolation

A one-sided capture could replace the other branch's local value after an unrelated call. The join now includes the uncaptured local only from the same invocation. Global declarations stay within their defining function. [Generated branch controls](../datasets/README.md#branch-isolation-checks) passed all 216 reads in 108 programs. All 799 tests, security and package checks, Windows VS Code diagnosis and refresh, SDK fixtures and cached project and graph references passed. Predictions were stable under three additional hash seeds. The release blockers remain.

Medians were 17.31 ms for 100 loops, 1.69 ms for 100 aliased fields, 11.53 ms for 100 polymorphic calls, 16.01 ms for 100 returned closures and 9.36 ms for 500 pre-parsed modules. VSIX SHA-256 is `97f5087592f071e6d2cc4015cdbc6dc8705758c638131500ac86dd3e12f434a9`.

## 2.0 milestone 27 - offline assurance

[Offline verification](../datasets/README.md#offline-verification) now runs all nine cached SDK, independent, call graph, project and path review commands. Cache readers reject invalid shapes, duplicate keys and oversized inputs. A supplied cache cannot trigger an implicit network fallback. The package and engine did not change in this phase. The local routine passed all 813 tests, security and packaging checks and all cached comparisons. Repeating with `--release-checks` exited 1 and reported both historical failures. The confirmation and transfer groups have one and three more direct Pysa false positives respectively than the historical comparison. One additional direct negative remains relative to the precision baseline. No labels or release conditions were changed.

Medians were 18.09 ms for 100 loops, 1.77 ms for 100 aliased fields, 12.01 ms for 100 polymorphic calls, 18.20 ms for 100 returned closures and 10.36 ms for 500 pre-parsed modules. Timings vary with host load. Windows desktop verification passed on the same VSIX in milestone 26. The online dependency audit and remote platform jobs are separate. Next evaluate disagreements where the upstream observation is at a caller, keeping direct-position and path evidence separate. Obtain new independent evidence before drawing conclusions about generalization.

## 2.0 milestone 28 - caller reconciliation

The [supplemental comparison](../datasets/BLIND.md#reconciliation-by-sink-reachability) uses every Pysa observation, including earlier misses. It verified 12 caller-only detections and found ten missed caller-only endpoints. Two ambiguous candidate positions received no credit. The original location tests still fail. No raw expectation, release check or analyzer code changed. All 826 tests, the local security and package checks, the cached comparisons and the new reconciliation passed. The unchanged extension reported 39 fixture findings. Medians for 100 loops and 100 aliased fields were 17.27 ms and 1.67 ms respectively.

## 2.0 milestone 29 - indexed mutation and abstract methods

Standalone previews resolve declared indexing methods through local inheritance and imports. Real calls use the actual arguments. Imported abstract method markers preserve binding. Ordinary unknown calls receiving list arguments invalidate length assumptions. Unknown lengths, arbitrary decorators, indirect mutation through opaque callees and external contracts remain limitations.

The [paired comparison](../datasets/BLIND.md#indexed-writes-and-inherited-methods) removed one impossible write and recovered two previously missed caller paths. No direct positives or matched paths were lost. Direct negatives increased by one overall. The historical release checks remain blocked on three newly reported direct negatives against the precision baseline and increases of one and four in confirmation and transfer against the initial comparison. No threshold or label changed.

All 855 tests, package, report privacy, cached datasets, and Windows desktop extension checks passed. Medians were 17.65 ms for 100 loops, 1.65 ms for 100 aliased fields, 11.34 ms for 100 polymorphic calls and 9.44 ms for 500 pre-parsed modules. VSIX SHA-256 is `a60819a18f44722adf3300d8096ccde1985201f455b8ad8ef5bd488e8e27be25`.

## 2.0 milestone 30 - independent synthetic evaluation

[Paired predictions](../datasets/README.md#fresh-paired-flow-and-guard-evaluation) matched across engines 3e8a67a and a23446e and two additional hash seeds. DataFlowBench had 25 TP, 1 FP, 3 FN and 27 TN. CodeQL had 68 TP, 45 FP, 1 FN and 10 TN. Public labels were masked from the engine. These synthetic families do not establish real-world accuracy. The custom sanitizer group had no correctly rejected negatives. Model explicit policy separately from inference. Exception transfer and branch validation need additional independent controls.

All 882 tests, local dependency metadata, report privacy, package, cached suites and workload checks passed. No changes to the extension or engine followed the fresh scores. Medians for 100 loops, 100 aliased fields and 500 pre-parsed modules were 17.51 ms, 1.69 ms and 9.52 ms. The Pysa release checks remain blocked. Remote jobs and the online dependency advisory audit were not run.

## 2.0 milestone 31 - Pysa input contracts and object controls

The [separate input comparison](../datasets/BLIND.md#constructor-policy-sensitivity) applies four explicit declarations from the pinned model inputs. Supplying these assumptions changed four false negatives and one false positive to correct results, without losing other positives. This is a policy sensitivity result only. The default scanner never trusts repository policy to suppress a warning. Local object identity controls matched CPython at each observation site. No external fixture ran.

All 902 tests, current and supplemental offline comparisons, package, security checks and workloads passed. The unchanged package passed desktop testing in milestone 29. Medians for 100 loops, 100 aliased fields, 100 polymorphic calls and 500 pre-parsed modules were 17.92 ms, 1.67 ms, 11.29 ms and 9.67 ms. Both original release checks still exit 1. Keep the release on hold. Next target explicit validation policy, exception propagation and additional independent evidence for the unresolved misses.

## 2.0 milestone 32 - conditional scalar validation

[Guard rerun](../datasets/README.md#scalar-validation-regression-checks) reduced custom false positives from 35 to 6 and common false positives from 9 to 2. All previously detected cases stayed detected. A per-observation comparison against the original results and a new guard reference prevent a gain from hiding a lost positive. No original Pysa scores or release conditions changed. The suite has been reviewed and now measures regressions.

All 942 tests, package and privacy checks, offline comparisons, Windows VS Code verification and dependency metadata passed. Medians were 24.66 ms for 100 guards, 22.99 ms for 100 loops and 11.42 ms for 500 pre-parsed modules. Timings varied with host load. A repeat guard run took 34.25 ms. No speedup is inferred. VSIX SHA-256 is `efa5ca443c31a793c2d50c1c582142da7e07b1cf5d0e8194c3da120347b809c2`. The original release holds remain.


## 2.0 milestone 33 - exception propagation

Explicit failures carry their raised object and shared heap changes to the caller's handler. Ordinary return state stays separate. A nested handler in a cleanup restores the pending exception. The first matching handler receives known exception types. Unresolved types, exception groups and implicit failures remain conservative. Direct synchronous calls can stop normal execution on a proven exceptional exit. Arbitrary dispatch, generator scheduling and external exception contracts remain open.

The [exception comparison](../datasets/README.md#exception-propagation-regression-checks) recovered two DataFlowBench positives with zero new disagreements. The CodeQL guard gains held. The original project observations are unchanged. All 968 tests, cached comparisons, privacy checks, package checks, dependency metadata and Windows VS Code verification passed. The historical Pysa checks `--guard` and `--release` still exited 1. Release remains blocked. No remote jobs or online dependency advisory audit ran.

The local validation run measured medians of 24.24 ms for 100 scalar guards, 26.35 ms for 100 caught exceptions, 20.35 ms for 100 loops and 11.09 ms for 500 pre-parsed modules. VSIX SHA-256 is `f3efb6e0449c8f72327b45b35b0e4bbff08caa83399462260b104a7cd62c6399`. Next investigate the remaining loop and anonymous implementation cases with independent controls and validate generalization on previously unused projects.


## 2.0 milestone 34 - anonymous callbacks and dynamic classes

The [dispatch rerun](../datasets/README.md#dynamic-dispatch-regression-checks) recovered one missed positive and retained all other reviewed outcomes. Closures keep defaults and captured cells distinct from the bound receiver. A class allocation is identified by syntax and calling context. Dynamic class generation requires a known name, resolvable bases and an explicit mapping. Unknown factories and external implementations remain limitations.

All 1,002 tests, cached benchmarks, package and privacy checks, dependency metadata and Windows VS Code verification passed. Median times were 11.01 ms for 100 dynamic method calls, 13.93 ms for 100 polymorphic calls and 22.52 ms for 100 loops. The original Pysa release holds remain. VSIX SHA-256 is `024fbaad532b77c6d102409a2772383f48ed1db65079bf58927fa517529cc408`.


## 2.0 milestone 35 - loop-carried data flow

For eligible literal sequences and unshadowed integer ranges, the flow graph separates up to eight iterations with at most 512 extra nodes per graph. Each iteration can allocate distinct objects while closures share the enclosing frame. Known nonempty loops that cannot be expanded enter the body before converging. Uncertain inputs retain both zero iterations and repeated execution. The cost rules still use the ordinary cyclic graph.

The [loop comparison](../datasets/README.md#counted-loop-regression-checks) removed one false alarm and kept every previously detected positive. All 56 reviewed DataFlowBench observations now agree. The original Pysa and CodeQL observations are unchanged. Both historical Pysa checks still exit 1. The precision guard counts three additional direct negatives and the release comparison counts one additional confirmation false positive and four on transfer. Release remains blocked. Next validate on previously unused projects and resolve these differences while retaining the original recall checks.

All 1,063 tests, cached comparisons, package and privacy checks, dependency metadata checks and Windows VS Code verification passed locally. Medians were 22.07 ms for 100 ordinary loops, 21.50 ms for 100 five-iteration loops, 2.18 ms for 100 aliased fields, 19.34 ms for 100 polymorphic calls, 10.97 ms for 100 dynamic methods and 12.98 ms for 500 pre-parsed modules. Host load varies. No remote CI or online advisory audit ran. VSIX SHA-256 is `b18d18eeb9e1646d85db1bf3ec51175194872a31f32f0ed1a048e94ea0cb6262`.


## 2.0 milestone 36 - caller attribution and Pysa release conflict

The editor can trace a request through mutable arguments or a receiver. [Caller attribution](../datasets/BLIND.md#exact-caller-attribution) matched 22 of 23 proposed paths to exact upstream source, caller and sink positions. All 14 historical caller-supported sinks and 68 direct positives stayed detected. Across all Pysa issue positions there were 90 matches, 11 extra positions and 64 misses. Retaining the seven supported transfer sinks conflicts with the historical limit of three direct negatives. No warning, label or release condition changed. Both historical checks still exit 1.

All 1,086 tests, offline comparisons, package and privacy checks, dependency metadata and Windows VS Code verification passed. Medians were 23.37 ms for 100 loops, 13.79 ms for 100 polymorphic calls and 16.43 ms for 500 pre-parsed modules. VSIX SHA-256 is `f458768b1b93179fb85859a71262879ff0af621a7be63acc3bc6988cc041cc10`. Next evaluate previously unused modules and project directories before any further engine tuning.


## 2.0 milestone 37 - wrapper identity and source-only predictions

The [prediction pass](../datasets/README.md#sealed-project-evaluation) found an incomplete graph caused by treating different closures as a recursive call. The active set now tracks the function and its closure cell. Genuine cycles still produce an incomplete result. The same eight-frame cap applies. The 64 other predictions were unchanged and all 65 completed before any upstream labels were fetched.

All 1,103 tests, existing cached comparisons, package, privacy, Windows desktop and dependency metadata checks passed. Measured medians were 18.49 ms for 100 returned closures, 11.53 ms for 100 dynamic methods and 22.64 ms for 100 loops. VSIX SHA-256 is `d21a17dbedc6b6bfdb5406cc0de07462af9c1d8cdded9090b2d1d517fda26087`. Both original release holds remain in place. The next milestone scores the sealed results.


## 2.0 milestone 38 - first results on unused synthetic projects

The [sealed comparison](../datasets/README.md#first-results-from-the-sealed-projects) recorded 43 matched, 15 extra and 12 missed Pysa issue positions in 13 modules. The 51 untouched PyCG projects had 85 matching named local edges and 20 extras. One separate diagnostic project had four matching edges. Both repositories had contributed different cases before. These results measure synthetic transfer and cannot establish production precision or recall.

All 1,112 tests, cached comparisons, package, privacy and dependency checks passed. The VSIX is unchanged since desktop verification at milestone 37. Medians were 22.59 ms for 100 loops and 18.44 ms for 100 closures. Both historical Pysa release holds remain. Next address imprecise collection captures with separate language-level controls and keep the first report frozen.


## 2.0 milestone 39 - structural pattern captures

[Reviewed Pysa projects](../datasets/README.md#pattern-capture-regression-checks) gained two issue matches and removed six extra reports without displacing any previous hit. The 13-module result is now 45 matches, nine extra positions and ten misses. The first run remains frozen. The PyCG results and all earlier Pysa split results stayed unchanged. A stress test initially exhausted the reference bound at 33 repeated captures. For a first case with a proven literal shape, skipping the impossible pattern failure now keeps all 100 iterations within the existing budget. Failed guards and uncertain matches keep their alternatives.

All 1,146 tests, offline comparisons, privacy, package, dependency metadata and Windows VS Code checks passed locally. Medians were 16.54 ms for 100 nested patterns, 22.11 ms for 100 loops and 11.24 ms for 100 dynamic methods. VSIX SHA-256 is `48777dfa6b1df9ff9bfc0e9a2b5a5b16d290d17e68be6f5b8d0ce7e0609bc963`. No remote workflow or online dependency advisory audit ran. Both original Pysa release checks still exit 1. Keep the release on hold. Remaining work includes distinguishing method previews from concrete inherited calls, improving context-manager flows and testing control-flow precision against another untouched cohort.


## 2.0 milestone 40 - inherited method evidence

[Caller comparison](../datasets/README.md#inherited-method-traces) removed six duplicate positions in the reviewed projects. All previously matched issue locations, paths, direct observations and earlier graph comparisons were retained. The default receiver is a fallback for methods without a known caller. Assumptions are limited to the direct initializer evidence. Nested and dynamic state can still be imprecise.

The local suite passed 1,157 tests, caches, package, privacy and dependency metadata checks. The 100-loop median was 22.83 ms. Original release holds remain. The combined candidate will receive desktop verification after context and control-flow work.


## 2.0 milestone 41 - context protocols

The flow graph installs a cleanup after each successful context entry and routes fallthrough, return, break, continue and raised values through the saved exit method. Known literal exit decisions control suppression. Unknown decisions keep both explicit failure routes. Dynamic external managers and generator scheduling remain approximate. The [comparison](../datasets/README.md#context-manager-comparison) records one new disagreement backed by a Python control and three recovered hits across two suites.

All 1,176 tests, updated offline comparisons, privacy, packaging and dependency metadata checks passed. The 100-manager workload took 18.78 ms median. The advisory audit of freshly resolved requirements was clean. A separate check of the ambient interpreter flagged Werkzeug 3.1.8. The project environment and dependency floor are addressed in the production checkpoint. Historical release gates still hold.


## 2.0 milestone 42 - branch and short-circuit semantics

[Reviewed call edges](../datasets/README.md#branch-and-expression-regression) lost eleven extra reports while retaining every prior match. Open classes, alternative callable bindings and nonliteral while headers remain conservative. A prototype that pruned the first iteration of a general loop lost an earlier hit and was discarded.

The isolated project environment passed all 1,200 tests, cached comparisons, package, privacy and dependency metadata checks. Medians were 22.46 ms for 100 loops and 22.96 ms for 100 five-trip loops. The two historical release comparisons are still blocked. The next comparison freezes the starting and updated engine on new projects before scoring.


## 2.0 milestone 43 - independent paired control-flow validation

[First results](../datasets/README.md#first-control-flow-holdout-results) on 63 single-file PyCG projects raised matched named edges from 89 to 112 of 140 with ten remaining extra edges. The 15 Pysa modules had 12 of 14 issue locations matched with three extras in both versions. The gains were concentrated in context protocols and literal matching. These are new projects in known upstream benchmark families.

All 1,210 tests, offline comparisons, package, privacy and dependency metadata checks passed. The package is unchanged since milestone 42. The 100-loop median was 21.34 ms. Raw Pysa release holds remain. Review standard-library context adapters and cleanup scheduling while keeping the first-run comparisons immutable.


## 2.0 milestone 44 - standard context library

The [reviewed comparison](../datasets/README.md#context-library-follow-up) gained five eligible edges in the context-manager group. All earlier matches were preserved across both holdout families. Local bindings take precedence over known imports. A parameter with unknown identity still retains its possible input. Stack entries use the same bounded heap and work limits as other mutable values. Alternative callbacks branch from the same saved state. The model omits arbitrary generators and callbacks registered during cleanup.

All 1,219 tests, five subtests, offline comparisons, JavaScript syntax, report privacy, VSIX parity and dependency checks passed. Median time for 100 loops was 21.83 ms. The project environment audit returned no known advisories for its 15 installed runtime and test libraries. The two raw historical comparisons remain separate release requirements.


## 2.0 milestone 45 - measurement and release constraints

The [paired placement report](../datasets/BLIND.md#direct-placement-and-conflicting-release-criteria) preserves all 68 raw direct hits. Fourteen caller-only observations are independently corroborated. The location check rejects a changed inventory, lost direct positives, unsupported moves and new individual position errors. The old transfer budget demands at least four endpoint losses. No fixture, predicted value, historical snapshot or required gate was changed.

All 1,229 tests and five subtests, the cached comparisons, privacy, package and dependency metadata checks passed. The median for 100 loops was 21.70 ms. Raw release comparisons remain blocking even when the new measurement passes.


## 2.0 milestone 46 - production and maintenance review

The [release command](../PUBLISHING.md#candidate-verification) replays cached labels before tag checks, rejects duplicate package entries and reports every failing comparison. The desktop test exercised an inherited bound method registered inside an exit stack. The finding appeared only after cleanup, linked back to the registration and method, and cleared after an edit. The packaged file has SHA-256 `f83605d2ed10db1078ca21b299f1c196c6f8021a05ec680a97102f9626a54456`.

The local suite passed 1,231 tests and five subtests. Warm medians were 19.75 ms for 100 managed blocks, 45.10 ms for a stack of 100 deferred calls and 12.18 ms for 500 pre-parsed modules. These timings describe this workstation. The audit returned no known advisories for the 14 freshly resolved packages or 15 installed project libraries. The project environment uses Werkzeug 3.1.9. The global interpreter was left unchanged.

The reserved graph check matched all 35 eligible edges. Both historical commands still exited 1. Confirmation is one raw extra over budget, transfer is four over, and three new individual disagreements have confirmed caller paths. The [evidence](../datasets/pysa-placement.json) is reproducible without changing the original predictions. Release remains on hold. Keep the scheduled audit and per-case checks active and use new labeled upstream projects for the next blind comparison. No GitHub update or publication was performed.


## 2.0 milestone 47 - final local verification

The [current release policy](../datasets/BLIND.md#current-release-policy) resolves the earlier measurement conflict. Commit f373723 froze the Pysa observations from 7b57cab before the change. The full replay passed for the baseline, confirmation and transfer cohorts. Both historical sink-only diagnostics still reproduce their original failures. No scanner code, historic prediction, label or threshold was modified. The change concerns how the release comparison assigns findings to positions.

| Phase | Local acceptance evidence |
| --- | --- |
| 1. Audit and planning | Identified the conflict between seven supported transfer sinks and a historical raw budget of three. Recorded each protected identity before migration. |
| 2. Architecture | The release evaluator verifies input and prediction fingerprints, derives a separate comparison view and checks the original CodeQL results unchanged. |
| 3. Detection | Kept all 68 direct hits, all 90 matched issue positions, all 22 verified paths and all 14 supported endpoints. |
| 4. Testing and validation | 1,265 tests and five subtests passed. Controls reject stale predictions, missing cohorts, substituted arguments and changed endpoints. All 35 reserved PyCG edges matched. The separate 78-project regression suite passed. |
| 5. Optimization | Windows CPython 3.14.10 medians were 1.07 ms for the editor fixture, 8.05 ms for five files, 18.55 ms for 100 managed blocks and 43.43 ms for 100 deferred calls. |
| 6. Production | Package parity, JavaScript syntax, report privacy, dependency consistency and the desktop VS Code integration passed. The advisory checks returned no known vulnerabilities among the 15 installed project libraries or the 14 freshly resolved packages. |
| 7. Release and maintenance | The local release command passed with the original 2.0.0 VSIX and the SHA-256 recorded in milestone 46. Exercised the CI input path offline against 50 pinned file URLs. The workflow requires the combined checks on each run. |

The [location report](../datasets/pysa-placement.json) records 68 hits, ten extras and 38 misses at probe positions. The full inventory records 90 matches, 11 extras and 64 misses. These are reviewed synthetic datasets. New independent accuracy estimates require new held-out data.

For subsequent updates, run `python -B tools/validate.py --cache-dir tmp --release-checks`, the desktop test and both dependency audits. Preserve the [retention reference](../datasets/pysa-retention.json) when reviewing new predictions. The GitHub update, hosted CI and any separate publication decision remain outside this local run.
